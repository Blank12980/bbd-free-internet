import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";

const DEFAULT_ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);
const WS_GUID = "258EAFA5-E914-47DA-95AB-C5AB0DC85B11";
const MAX_WS_PAYLOAD_BYTES = 1024 * 1024;
const IDLE_TIMEOUT_MS = 120_000;

function parseAllowedPorts(raw) {
  if (!raw || typeof raw !== "string") return DEFAULT_ALLOWED_PORTS;
  const set = new Set();
  for (const part of raw.split(",")) {
    const n = Number.parseInt(part.trim(), 10);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && n !== 25) set.add(n);
  }
  return set.size > 0 ? set : DEFAULT_ALLOWED_PORTS;
}

function isPrivateIpv4Octets(a, b) {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

export function isDisallowedHost(rawHost, allowLoopback = false) {
  if (typeof rawHost !== "string") return true;
  const lower = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!lower || lower.length > 253 || lower.includes("/") || lower.includes("@")) return true;
  if (allowLoopback && (lower === "127.0.0.1" || lower === "::1")) return false;
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".lan") ||
    lower.endsWith(".home.arpa")
  ) {
    return true;
  }
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (v4) {
    const octets = v4.slice(1).map((x) => Number.parseInt(x, 10));
    if (v4.slice(1).some((p) => p.length > 1 && p.startsWith("0"))) return true;
    if (octets.some((o) => o < 0 || o > 255)) return true;
    return isPrivateIpv4Octets(octets[0], octets[1]);
  }
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(lower)) {
    return true;
  }
  if (lower.includes(":")) {
    if (lower === "::" || lower === "::1") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb") || lower.startsWith("ff")) {
      return true;
    }
    if (lower.startsWith("::ffff:")) {
      return isDisallowedHost(lower.slice(7), allowLoopback);
    }
  }
  return false;
}

function timingSafeBearerMatch(headerValue, expectedToken) {
  if (!expectedToken || typeof headerValue !== "string") return false;
  if (!headerValue.toLowerCase().startsWith("bearer ")) return false;
  const provided = headerValue.slice(7).trim();
  if (!provided) return false;
  const a = crypto.createHash("sha256").update(provided).digest();
  const b = crypto.createHash("sha256").update(expectedToken).digest();
  return crypto.timingSafeEqual(a, b);
}

function neutralNotFound(res) {
  res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
  res.end("Not Found");
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
  });
  res.end(payload);
}

function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuf]);
}

export function createRelayServer(options = {}) {
  const relayToken = (options.relayToken ?? process.env.RELAY_TOKEN ?? "").trim();
  const allowedPorts = parseAllowedPorts(options.allowedPorts ?? process.env.ALLOWED_PORTS);
  const allowLoopback = Boolean(
    options.allowLoopback ?? process.env.ALLOW_LOOPBACK_FOR_TEST === "1",
  );

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    if (!timingSafeBearerMatch(req.headers.authorization, relayToken)) {
      return neutralNotFound(res);
    }
    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true, profile: "container_relay", version: "1.0.0" });
    }
    if (req.method === "GET" && url.pathname === "/capabilities") {
      return sendJson(res, 200, {
        ok: true,
        service: "edge-relay-service",
        profile: "container_relay",
        version: "1.0.0",
        capabilities: {
          wss_relay: true,
          telegram_ws: false,
          vless_ws: false,
          xhttp_h2: false,
          xhttp_packet_up: false,
          xdrive_bxd1: false,
          private_doh: false,
          diag_beacon: false,
          telemetry_priors: false,
          update_mirror: false,
          turn_credentials: false,
          profile_sync: false,
          bootstrap_mirror: false,
          proxy_pool: false,
        },
      });
    }
    return neutralNotFound(res);
  });

  server.on("upgrade", (req, wsSock, head) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    if (url.pathname !== "/tunnel" || !timingSafeBearerMatch(req.headers.authorization, relayToken)) {
      wsSock.end("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found");
      return;
    }
    const wsKey = req.headers["sec-websocket-key"];
    if (!wsKey || String(req.headers.upgrade || "").toLowerCase() !== "websocket") {
      wsSock.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    const dstHost = (url.searchParams.get("dst") || url.searchParams.get("host") || "").trim();
    const dstPort = Number.parseInt(url.searchParams.get("port") || "443", 10);
    if (!Number.isInteger(dstPort) || dstPort === 25 || !allowedPorts.has(dstPort)) {
      wsSock.end("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nforbidden_port");
      return;
    }
    if (isDisallowedHost(dstHost, allowLoopback)) {
      wsSock.end("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nforbidden_host");
      return;
    }

    const upstream = net.connect({ host: dstHost, port: dstPort });
    upstream.setTimeout(IDLE_TIMEOUT_MS);
    wsSock.setTimeout(IDLE_TIMEOUT_MS);

    let upgraded = false;
    let closed = false;
    const teardown = () => {
      if (closed) return;
      closed = true;
      upstream.destroy();
      wsSock.destroy();
    };

    upstream.once("error", () => {
      if (!upgraded && !closed) {
        closed = true;
        wsSock.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      } else {
        teardown();
      }
    });
    upstream.once("timeout", teardown);
    wsSock.once("timeout", teardown);
    wsSock.once("error", teardown);
    wsSock.once("close", teardown);
    upstream.once("close", () => {
      if (upgraded && !closed) {
        try {
          wsSock.write(encodeWsFrame(0x8, Buffer.alloc(0)));
        } catch {
          // ignore
        }
      }
      teardown();
    });

    upstream.once("connect", () => {
      if (closed) return;
      upgraded = true;
      const accept = crypto.createHash("sha1").update(String(wsKey) + WS_GUID).digest("base64");
      wsSock.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );

      let pending = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
      const drainFrames = () => {
        while (pending.length >= 2) {
          const b0 = pending[0];
          const b1 = pending[1];
          const opcode = b0 & 0x0f;
          const masked = (b1 & 0x80) !== 0;
          let payloadLen = b1 & 0x7f;
          let offset = 2;
          if (payloadLen === 126) {
            if (pending.length < 4) return;
            payloadLen = pending.readUInt16BE(2);
            offset = 4;
          } else if (payloadLen === 127) {
            if (pending.length < 10) return;
            const bigLen = pending.readBigUInt64BE(2);
            if (bigLen > BigInt(MAX_WS_PAYLOAD_BYTES)) {
              teardown();
              return;
            }
            payloadLen = Number(bigLen);
            offset = 10;
          }
          if (payloadLen > MAX_WS_PAYLOAD_BYTES || !masked) {
            teardown();
            return;
          }
          const maskLen = 4;
          if (pending.length < offset + maskLen + payloadLen) return;
          const maskKey = pending.subarray(offset, offset + maskLen);
          const payload = Buffer.from(pending.subarray(offset + maskLen, offset + maskLen + payloadLen));
          for (let i = 0; i < payload.length; i += 1) {
            payload[i] ^= maskKey[i & 3];
          }
          pending = pending.subarray(offset + maskLen + payloadLen);

          if (opcode === 0x8) {
            wsSock.write(encodeWsFrame(0x8, Buffer.alloc(0)));
            teardown();
            return;
          }
          if (opcode === 0x9) {
            wsSock.write(encodeWsFrame(0xa, payload));
          } else if (opcode === 0x1 || opcode === 0x2 || opcode === 0x0) {
            upstream.write(payload);
          }
        }
      };

      drainFrames();
      wsSock.on("data", (chunk) => {
        pending = Buffer.concat([pending, chunk]);
        drainFrames();
      });
      upstream.on("data", (chunk) => {
        if (!closed) {
          wsSock.write(encodeWsFrame(0x2, chunk));
        }
      });
    });
  });

  return server;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("server.mjs")) {
  const port = Number.parseInt(process.env.PORT || "8080", 10);
  if (!process.env.RELAY_TOKEN || process.env.RELAY_TOKEN.trim().length < 8) {
    console.error("RELAY_TOKEN (>= 8 chars) is required.");
    process.exit(1);
  }
  const srv = createRelayServer();
  srv.listen(port, "0.0.0.0", () => {
    console.log(`container-relay listening on :${port}`);
  });
}
