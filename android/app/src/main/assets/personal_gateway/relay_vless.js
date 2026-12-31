import { resolveConfiguredVlessUuidBytes, timingSafeEqualBytes } from "./auth.js";
import {
  createWebSocketPairCompat,
  createWsUpgradeResponse,
  openTcpWithProxyFallback,
  safeJsonResponse,
  validateTarget,
} from "./net_guard.js";

const decoder = new TextDecoder();

/**
 * Pure parser for VLESS v0 request header:
 *   0x00 || uuid(16) || addons_len(1) || addons || cmd(1=TCP, 2=UDP) || port_be16 || atyp(1|2|3) || addr || payload
 */
export function parseVlessRequestHeader(raw) {
  const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
  if (bytes.byteLength < 22) {
    return { ok: false, error: "vless_header_too_short" };
  }
  const version = bytes[0];
  if (version !== 0x00) {
    return { ok: false, error: "vless_unsupported_version" };
  }
  const uuid = bytes.slice(1, 17);
  const addonsLen = bytes[17];
  let off = 18 + addonsLen;
  if (off + 4 > bytes.byteLength) {
    return { ok: false, error: "vless_truncated_addons" };
  }
  const cmd = bytes[off];
  off += 1;
  if (cmd !== 1 && cmd !== 2) {
    return { ok: false, error: "vless_unsupported_cmd" };
  }
  const port = (bytes[off] << 8) | bytes[off + 1];
  off += 2;
  const atyp = bytes[off];
  off += 1;
  let host = "";
  if (atyp === 1) {
    if (off + 4 > bytes.byteLength) return { ok: false, error: "vless_truncated_ipv4" };
    host = `${bytes[off]}.${bytes[off + 1]}.${bytes[off + 2]}.${bytes[off + 3]}`;
    off += 4;
  } else if (atyp === 2) {
    if (off + 1 > bytes.byteLength) return { ok: false, error: "vless_truncated_domain_len" };
    const domLen = bytes[off];
    off += 1;
    if (domLen === 0 || off + domLen > bytes.byteLength) {
      return { ok: false, error: "vless_truncated_domain" };
    }
    host = decoder.decode(bytes.slice(off, off + domLen));
    off += domLen;
  } else if (atyp === 3) {
    if (off + 16 > bytes.byteLength) return { ok: false, error: "vless_truncated_ipv6" };
    const groups = [];
    for (let i = 0; i < 8; i += 1) {
      const val = (bytes[off + i * 2] << 8) | bytes[off + i * 2 + 1];
      groups.push(val.toString(16));
    }
    host = groups.join(":");
    off += 16;
  } else {
    return { ok: false, error: "vless_unknown_atyp" };
  }
  return {
    ok: true,
    version,
    uuid,
    cmd,
    port,
    atyp,
    host,
    payload: bytes.slice(off),
  };
}

function concatUint8(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

async function resolveDnsUdpFrame(dnsQuery, env) {
  const upstream = (env?.DOH_UPSTREAM || "https://1.1.1.1/dns-query").trim();
  const fetcher = typeof env?.__fetch === "function" ? env.__fetch : fetch;
  const res = await fetcher(upstream, {
    method: "POST",
    headers: {
      "content-type": "application/dns-message",
      accept: "application/dns-message",
    },
    body: dnsQuery,
    signal: AbortSignal.timeout(4000),
  });
  if (!res.ok) {
    throw new Error(`doh_status_${res.status}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

export async function handleVlessWs(request, url, env) {
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
  }
  const expectedUuid = await resolveConfiguredVlessUuidBytes(env);
  if (!expectedUuid) {
    return safeJsonResponse({ ok: false, error: "vless_uuid_not_configured" }, 500);
  }

  const [client, server] = createWebSocketPairCompat(env);
  server.accept();

  const proxyIpHint = url.searchParams.get("proxyip");
  let mode = "init"; // "init" | "tcp" | "udp53" | "closed"
  let writer = null;
  let respHeaderSent = false;
  let udpBuf = new Uint8Array(0);

  const sendWithVlessPrefix = (payload) => {
    if (!respHeaderSent) {
      respHeaderSent = true;
      const prefix = new Uint8Array([0x00, 0x00]);
      server.send(payload.byteLength > 0 ? concatUint8(prefix, payload) : prefix);
    } else if (payload.byteLength > 0) {
      server.send(payload);
    }
  };

  const closeAll = (code = 1000, reason = "") => {
    if (mode === "closed") return;
    mode = "closed";
    try {
      server.close(code, reason);
    } catch {
      // ignore
    }
    if (writer) {
      writer.close().catch(() => {});
      writer = null;
    }
  };

  const drainUdpDns = async (chunk) => {
    udpBuf = concatUint8(udpBuf, chunk);
    while (udpBuf.byteLength >= 2) {
      const qLen = (udpBuf[0] << 8) | udpBuf[1];
      if (qLen === 0 || qLen > 4096) {
        closeAll(1008, "invalid_udp_len");
        return;
      }
      if (udpBuf.byteLength < 2 + qLen) break;
      const query = udpBuf.slice(2, 2 + qLen);
      udpBuf = udpBuf.slice(2 + qLen);
      try {
        const answer = await resolveDnsUdpFrame(query, env);
        const frame = new Uint8Array(2 + answer.byteLength);
        frame[0] = (answer.byteLength >> 8) & 0xff;
        frame[1] = answer.byteLength & 0xff;
        frame.set(answer, 2);
        sendWithVlessPrefix(frame);
      } catch {
        closeAll(1011, "doh_failed");
        return;
      }
    }
  };

  server.addEventListener("message", async (event) => {
    if (mode === "closed") return;
    const chunk =
      event.data instanceof ArrayBuffer
        ? new Uint8Array(event.data)
        : event.data instanceof Uint8Array
          ? event.data
          : null;
    if (!chunk) {
      closeAll(1003, "binary_required");
      return;
    }

    if (mode === "tcp") {
      if (writer && chunk.byteLength > 0) {
        writer.write(chunk).catch(() => closeAll(1011, "upstream_write_error"));
      }
      return;
    }
    if (mode === "udp53") {
      await drainUdpDns(chunk);
      return;
    }

    const parsed = parseVlessRequestHeader(chunk);
    if (!parsed.ok) {
      closeAll(1008, parsed.error);
      return;
    }
    if (!timingSafeEqualBytes(parsed.uuid, expectedUuid)) {
      closeAll(1008, "unauthorized");
      return;
    }

    if (parsed.cmd === 2) {
      if (parsed.port !== 53) {
        closeAll(1008, "udp_only_port_53");
        return;
      }
      mode = "udp53";
      await drainUdpDns(parsed.payload);
      return;
    }

    const check = validateTarget(parsed.host, parsed.port, env);
    if (!check.ok) {
      closeAll(1008, check.error);
      return;
    }

    let socket;
    try {
      ({ socket } = await openTcpWithProxyFallback(check.host, check.port, proxyIpHint, env));
    } catch {
      closeAll(1011, "upstream_connect_failed");
      return;
    }
    mode = "tcp";
    writer = socket.writable.getWriter();
    sendWithVlessPrefix(new Uint8Array(0));
    if (parsed.payload.byteLength > 0) {
      writer.write(parsed.payload).catch(() => closeAll(1011, "upstream_write_error"));
    }

    (async () => {
      const reader = socket.readable.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            sendWithVlessPrefix(value);
          }
        }
        closeAll(1000, "upstream_eof");
      } catch {
        closeAll(1011, "upstream_read_error");
      }
    })();
  });

  server.addEventListener("close", () => closeAll(1000, "client_close"));

  return createWsUpgradeResponse(client, env);
}
