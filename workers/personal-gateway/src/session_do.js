import { openTcpWithProxyFallback, parseHostPort, readBoundedBytes, safeJsonResponse, validateTarget } from "./net_guard.js";
import { TelemetrySessionDO } from "./telemetry_do.js";

const XDRIVE_MAGIC = [0x42, 0x58, 0x44, 0x31]; // "BXD1"
const XDRIVE_HEADER_LEN = 17;
const XDRIVE_FLAG_FIN = 0x01;
const MAX_XHTTP_POST_BYTES = 65_536;
const MAX_XDRIVE_FRAME_BYTES = 65_536;
const IDLE_ALARM_MS = 60_000;

export function encodeBxd1Frame(seq, fin, payload) {
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(payload || 0);
  const out = new Uint8Array(XDRIVE_HEADER_LEN + body.byteLength);
  out[0] = XDRIVE_MAGIC[0];
  out[1] = XDRIVE_MAGIC[1];
  out[2] = XDRIVE_MAGIC[2];
  out[3] = XDRIVE_MAGIC[3];
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setBigUint64(4, BigInt(seq), false);
  out[12] = fin ? XDRIVE_FLAG_FIN : 0;
  view.setUint32(13, body.byteLength, false);
  out.set(body, XDRIVE_HEADER_LEN);
  return out;
}

export function decodeBxd1Frame(raw, maxPayloadBytes = MAX_XDRIVE_FRAME_BYTES) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < XDRIVE_HEADER_LEN) {
    return { ok: false, error: "bxd1_too_short" };
  }
  for (let i = 0; i < 4; i += 1) {
    if (bytes[i] !== XDRIVE_MAGIC[i]) {
      return { ok: false, error: "bxd1_bad_magic" };
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const seq = Number(view.getBigUint64(4, false));
  const fin = (bytes[12] & XDRIVE_FLAG_FIN) !== 0;
  const payloadLen = view.getUint32(13, false);
  if (payloadLen > maxPayloadBytes || XDRIVE_HEADER_LEN + payloadLen > bytes.byteLength) {
    return { ok: false, error: "bxd1_length_out_of_bounds" };
  }
  return {
    ok: true,
    seq,
    fin,
    payload: bytes.slice(XDRIVE_HEADER_LEN, XDRIVE_HEADER_LEN + payloadLen),
  };
}

/**
 * SQLite-backed Durable Object powering:
 *  - Stateful HTTP/1.1 XHTTP `packet-up` sessions (`xhttp:<sid>`)
 *  - Stateful `BXD1` XDRIVE ring-buffer sessions (`xdrive:<sid>`)
 *  - Personal Telemetry v2 & per-ASN Strategy IR priors (`priors:global`)
 *
 * Intentionally avoids static `"cloudflare:workers"` import so Node.js `node --test`
 * can test the class directly with an in-memory SQLite storage shim.
 */
export class GatewaySessionDO extends TelemetrySessionDO {
  constructor(state, env) {
    super(state, env);
    this.xhttpSocket = null;
    this.xhttpWriter = null;
    this.xhttpChunks = [];
    this.xhttpWaiters = [];
    this.xhttpClosed = false;
    this.xhttpReaderStarted = false;

    this.xdriveSocket = null;
    this.xdriveWriter = null;
    this.xdriveNextDnSeq = 1;
    this.xdriveClosed = false;
    this.xdriveReaderStarted = false;
  }

  initSchema() {
    super.initSchema();
    const sql = this.state.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS xdrive_slots (
        seq INTEGER PRIMARY KEY,
        slot INTEGER NOT NULL,
        fin INTEGER NOT NULL,
        frame BLOB NOT NULL
      );
    `);
  }

  async bumpIdleAlarm() {
    if (typeof this.state.storage.setAlarm === "function") {
      await this.state.storage.setAlarm(Date.now() + IDLE_ALARM_MS);
    }
  }

  async ensureXhttpSocket(host, port, proxyIpHint) {
    if (this.xhttpSocket) return;
    const check = validateTarget(host, port, this.env);
    if (!check.ok) {
      throw new Error(check.error);
    }
    const { socket } = await openTcpWithProxyFallback(check.host, check.port, proxyIpHint, this.env);
    this.xhttpSocket = socket;
    this.xhttpWriter = socket.writable.getWriter();
    this.xhttpClosed = false;
    if (!this.xhttpReaderStarted) {
      this.xhttpReaderStarted = true;
      (async () => {
        const reader = socket.readable.getReader();
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              if (this.xhttpWaiters.length > 0) {
                this.xhttpWaiters.shift()(value);
              } else {
                this.xhttpChunks.push(value);
              }
            }
          }
        } catch {
          // ignore
        } finally {
          this.xhttpClosed = true;
          while (this.xhttpWaiters.length > 0) {
            this.xhttpWaiters.shift()(null);
          }
        }
      })();
    }
  }

  async handleXhttpRequest(request, url) {
    const rawHost = (url.searchParams.get("dst") || url.searchParams.get("host") || "").trim();
    const rawPort = Number(url.searchParams.get("port") || "443");
    const proxyIp = url.searchParams.get("proxyip");
    const migrateUrl = typeof this.env?.MIGRATE_URL === "string" ? this.env.MIGRATE_URL.trim() : "";
    const extraHeaders = migrateUrl ? { "X-Bootfi-Migrate-Url": migrateUrl } : {};

    try {
      await this.ensureXhttpSocket(rawHost, rawPort, proxyIp);
    } catch (err) {
      const msg = String(err?.message || "");
      const code = msg.startsWith("forbidden_") ? 403 : 502;
      return safeJsonResponse({ ok: false, error: msg || "upstream_connect_failed" }, code, extraHeaders);
    }
    await this.bumpIdleAlarm();

    if (request.method === "POST") {
      const bodyRes = await readBoundedBytes(request, MAX_XHTTP_POST_BYTES);
      if (!bodyRes.ok) {
        return safeJsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status, extraHeaders);
      }
      if (bodyRes.bytes.byteLength > 0 && this.xhttpWriter) {
        try {
          await this.xhttpWriter.write(bodyRes.bytes);
        } catch {
          return safeJsonResponse({ ok: false, error: "upstream_write_failed" }, 502, extraHeaders);
        }
      }
      if (url.searchParams.get("close") === "1" && this.xhttpWriter) {
        await this.xhttpWriter.close().catch(() => {});
        this.xhttpWriter = null;
      }
      return new Response(null, { status: 204, headers: extraHeaders });
    }

    if (request.method === "GET") {
      const self = this;
      const stream = new ReadableStream({
        async pull(controller) {
          if (self.xhttpChunks.length > 0) {
            controller.enqueue(self.xhttpChunks.shift());
            return;
          }
          if (self.xhttpClosed) {
            controller.close();
            return;
          }
          const next = await new Promise((resolve) => self.xhttpWaiters.push(resolve));
          if (!next) {
            controller.close();
          } else {
            controller.enqueue(next);
          }
        },
        cancel() {
          self.xhttpClosed = true;
          if (self.xhttpWriter) {
            self.xhttpWriter.close().catch(() => {});
            self.xhttpWriter = null;
          }
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "cache-control": "no-store",
          ...extraHeaders,
        },
      });
    }
    return new Response("Method Not Allowed", { status: 405 });
  }

  storeXdriveDownlink(payload, fin) {
    const seq = this.xdriveNextDnSeq;
    this.xdriveNextDnSeq += 1;
    const slot = (seq - 1) % 32;
    const frame = encodeBxd1Frame(seq, fin, payload);
    this.state.storage.sql.exec(
      `INSERT OR REPLACE INTO xdrive_slots (seq, slot, fin, frame) VALUES (?, ?, ?, ?);`,
      seq,
      slot,
      fin ? 1 : 0,
      frame,
    );
  }

  async ensureXdriveSocket(targetHeader, proxyIpHint) {
    if (this.xdriveSocket) return;
    const decoded = decodeURIComponent(targetHeader || "");
    const parsed = parseHostPort(decoded, 443);
    if (!parsed) throw new Error("forbidden_host");
    const check = validateTarget(parsed.host, parsed.port, this.env);
    if (!check.ok) throw new Error(check.error);
    const { socket } = await openTcpWithProxyFallback(check.host, check.port, proxyIpHint, this.env);
    this.xdriveSocket = socket;
    this.xdriveWriter = socket.writable.getWriter();
    this.xdriveClosed = false;
    if (!this.xdriveReaderStarted) {
      this.xdriveReaderStarted = true;
      (async () => {
        const reader = socket.readable.getReader();
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              for (let off = 0; off < value.byteLength; off += 12_288) {
                this.storeXdriveDownlink(value.slice(off, Math.min(value.byteLength, off + 12_288)), false);
              }
            }
          }
          this.storeXdriveDownlink(new Uint8Array(0), true);
        } catch {
          this.storeXdriveDownlink(new Uint8Array(0), true);
        } finally {
          this.xdriveClosed = true;
        }
      })();
    }
  }

  async handleXdriveRequest(request, url) {
    await this.bumpIdleAlarm();
    const sql = this.state.storage.sql;
    if (request.method === "PUT") {
      const bodyRes = await readBoundedBytes(request, MAX_XDRIVE_FRAME_BYTES + 64);
      if (!bodyRes.ok) {
        return safeJsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
      }
      const decoded = decodeBxd1Frame(bodyRes.bytes);
      if (!decoded.ok) {
        return safeJsonResponse({ ok: false, error: decoded.error }, 400);
      }
      const targetHdr = request.headers.get("X-Target") || url.searchParams.get("dst") || "";
      try {
        await this.ensureXdriveSocket(targetHdr, url.searchParams.get("proxyip"));
      } catch (err) {
        const msg = String(err?.message || "");
        return safeJsonResponse({ ok: false, error: msg || "upstream_connect_failed" }, msg.startsWith("forbidden_") ? 403 : 502);
      }
      if (decoded.payload.byteLength > 0 && this.xdriveWriter) {
        await this.xdriveWriter.write(decoded.payload);
      }
      if (decoded.fin && this.xdriveWriter) {
        await this.xdriveWriter.close().catch(() => {});
        this.xdriveWriter = null;
      }
      return new Response(null, { status: 204 });
    }

    if (request.method === "GET") {
      const rows = sql.exec(`SELECT seq, frame FROM xdrive_slots ORDER BY seq ASC LIMIT 1;`).toArray();
      if (rows.length === 0) {
        return new Response(null, { status: 204 });
      }
      const frame = rows[0].frame instanceof Uint8Array ? rows[0].frame : new Uint8Array(rows[0].frame);
      return new Response(frame, {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "cache-control": "no-store",
        },
      });
    }

    if (request.method === "DELETE") {
      const rows = sql.exec(`SELECT seq FROM xdrive_slots ORDER BY seq ASC LIMIT 1;`).toArray();
      if (rows.length > 0) {
        sql.exec(`DELETE FROM xdrive_slots WHERE seq = ?;`, rows[0].seq);
      }
      return new Response(null, { status: 204 });
    }
    return new Response("Method Not Allowed", { status: 405 });
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/xhttp")) {
      return this.handleXhttpRequest(request, url);
    }
    if (url.pathname.startsWith("/xdrive")) {
      return this.handleXdriveRequest(request, url);
    }
    return super.fetch(request);
  }

  async alarm() {
    if (this.xhttpWriter) {
      await this.xhttpWriter.close().catch(() => {});
      this.xhttpWriter = null;
    }
    this.xhttpSocket = null;
    this.xhttpClosed = true;
    while (this.xhttpWaiters.length > 0) {
      this.xhttpWaiters.shift()(null);
    }
    if (this.xdriveWriter) {
      await this.xdriveWriter.close().catch(() => {});
      this.xdriveWriter = null;
    }
    this.xdriveSocket = null;
    this.xdriveClosed = true;
    this.state.storage.sql.exec(`DELETE FROM xdrive_slots;`);
  }
}
