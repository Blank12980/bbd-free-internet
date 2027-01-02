# Serverless WSS Relay (Cloudflare Workers & Google Cloud Run)

`NodeKind::WssRelay` (`wss://` relay node) forwards TCP traffic from BootFI over an encrypted WebSocket-over-TLS (`WSS`) connection to a personal serverless endpoint. This helps when DPI blocks direct TLS/QUIC or when an origin service rejects your mobile/home ISP IP due to geo-blocking (`ORIGIN_GEO_OR_WAF`).

> [!WARNING]
> **Cloudflare Trust & Safety (`*.workers.dev` abuse flags):** automated Cloudflare scanners flag `cloudflare:sockets` and VLESS proxy scripts on `*.workers.dev`. BootFI's default 1-click auto-deploy now uploads the **zero-socket clean Service Worker** (`workers/personal-gateway/src/index_service.js`) with `STRICT_AUTH=true`, `TG_REQUIRE_SECRET=true`, neutral `404 Not Found` on unauthenticated paths, and a randomized neutral script name (`edge-sync-<6hex>`). For full WSS TCP tunneling, use a **Custom Domain** or deploy [`workers/container-relay/`](../workers/container-relay/README.md) on **Google Cloud Run**, **IBM Cloud Code Engine**, **Render**, or a self-hosted VPS (zero dependencies, Docker-ready).

> [!TIP]
> For a **deploy-once universal personal Cloudflare Worker** that combines safe HTTP/Fetch roles (Telegram WS `/apiws/<secret>`, Private DoH, Telemetry v2 + ASN Priors, APK Update Mirror, Diag Beacon, Realtime TURN, and E2EE Profile Sync) — and optionally legacy TCP/VLESS relay on custom domains — use [`workers/personal-gateway/`](../workers/personal-gateway/README.md).

## Protocol Contract

BootFI connects via WebSocket (`wss://.../tunnel?...`) and negotiates one target TCP connection per WebSocket stream:

- **Target host & port**: passed in query parameters (`?dst=<hostname>&port=<port>` as primary; relays should also accept legacy `?host=<hostname>` and headers `X-Target-Host`, `X-Target-Port`).
- **Optional Cloudflare-IP fallback**: `?proxyip=<host[:port]>` may be passed when direct `cloudflare:sockets` egress is blocked to Cloudflare-owned destination IP ranges.
- **Authentication**: optional `Authorization: Bearer <token>` header when an Auth Token secret is configured in BootFI (`SecretSlot.WSS_AUTH_TOKEN`).
- **Framing**: raw TCP bytes carried in RFC 6455 binary WebSocket frames (client-to-server frames are masked per RFC 6455).

> [!IMPORTANT]
> Deploy only on your own account and configure an auth token. Restrict allowed ports (e.g., `80`, `443`, `5222`, `8443`) and reject private/loopback target hosts on your relay so it cannot act as an open SSRF proxy.

---

## Option A: Cloudflare Workers (`cloudflare:sockets`)

Cloudflare Workers supports outbound TCP sockets via `connect()` from `cloudflare:sockets`.

1. Create a Worker (`wrangler init bootfi-wss-relay`) with the script below (`src/index.ts`).
2. Store a secret token: `npx wrangler secret put RELAY_TOKEN`.
3. Deploy: `npx wrangler deploy`.

```ts
import { connect } from "cloudflare:sockets";

interface Env {
  RELAY_TOKEN?: string;
  DEFAULT_PROXYIP?: string;
}

const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);

async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < ba.length; i += 1) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

function isPrivateOrLoopbackHost(host: string): boolean {
  const lower = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return (
    lower === "localhost" ||
    lower.endsWith(".local") ||
    lower.startsWith("127.") ||
    lower.startsWith("10.") ||
    lower.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(lower) ||
    lower === "::1" ||
    lower.startsWith("fc") ||
    lower.startsWith("fd") ||
    lower.startsWith("fe80:")
  );
}

function parseProxyFallback(raw: string | null): { hostname: string; port: number } | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const idx = trimmed.lastIndexOf(":");
  if (idx > 0 && !trimmed.endsWith("]")) {
    const port = Number(trimmed.slice(idx + 1));
    const hostname = trimmed.slice(0, idx).replace(/^\[|\]$/g, "");
    if (hostname && !isPrivateOrLoopbackHost(hostname) && port >= 1 && port <= 65535 && port !== 25) {
      return { hostname, port };
    }
  }
  const hostname = trimmed.replace(/^\[|\]$/g, "");
  return hostname && !isPrivateOrLoopbackHost(hostname) ? { hostname, port: 443 } : null;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    if (env.RELAY_TOKEN) {
      const auth = request.headers.get("Authorization") ?? "";
      const expected = `Bearer ${env.RELAY_TOKEN}`;
      if (!(await timingSafeEqualStrings(auth, expected))) {
        return new Response("Unauthorized", { status: 401 });
      }
    }

    const url = new URL(request.url);
    const host = (
      url.searchParams.get("dst") ||
      url.searchParams.get("host") ||
      request.headers.get("X-Target-Host") ||
      ""
    ).trim();
    const port = Number(url.searchParams.get("port") || request.headers.get("X-Target-Port") || "443");

    if (!host || isPrivateOrLoopbackHost(host) || !ALLOWED_PORTS.has(port)) {
      return new Response("Forbidden target", { status: 403 });
    }

    const proxyFallback = parseProxyFallback(url.searchParams.get("proxyip") || env.DEFAULT_PROXYIP || null);
    let socket;
    try {
      socket = connect({ hostname: host, port });
      await socket.opened;
    } catch (err) {
      if (!proxyFallback) {
        return new Response("Upstream connect failed", { status: 502 });
      }
      socket = connect(proxyFallback);
    }

    const [client, server] = Object.values(new WebSocketPair());
    server.accept();

    const writer = socket.writable.getWriter();

    server.addEventListener("message", (event) => {
      if (event.data instanceof ArrayBuffer) {
        writer.write(new Uint8Array(event.data)).catch(() => server.close(1011));
      } else if (typeof event.data === "string") {
        writer.write(new TextEncoder().encode(event.data)).catch(() => server.close(1011));
      }
    });

    server.addEventListener("close", () => {
      writer.close().catch(() => {});
    });

    (async () => {
      const reader = socket.readable.getReader();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value) server.send(value);
        }
        server.close(1000, "EOF");
      } catch {
        server.close(1011, "Upstream read error");
      }
    })();

    return new Response(null, { status: 101, webSocket: client });
  },
};
```

> [!NOTE]
> Free Workers plans may enforce egress limits to Cloudflare-owned IPs; for non-Cloudflare targets or Google/AI services hosted behind other CDNs, verify reachability from your chosen Worker region or use Google Cloud Run below.

---

## Option B: Google Cloud Run (Node.js)

Google Cloud Run runs full WebSocket + raw TCP egress from the region you select (e.g., `europe-west4`, `us-central1`).

1. Minimal `server.mjs` + `package.json` (`ws`):

```js
import http from "node:http";
import net from "node:net";
import { WebSocketServer } from "ws";

const PORT = Number(process.env.PORT || 8080);
const TOKEN = process.env.RELAY_TOKEN || "";
const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);

const server = http.createServer((_req, res) => {
  res.writeHead(200);
  res.end("ok");
});

const wss = new WebSocketServer({ server, path: "/tunnel" });

wss.on("connection", (ws, req) => {
  if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) {
    ws.close(1008, "Unauthorized");
    return;
  }
  const u = new URL(req.url || "/", "http://localhost");
  const host = (u.searchParams.get("dst") || u.searchParams.get("host") || req.headers["x-target-host"] || "").toString().trim();
  const port = Number(u.searchParams.get("port") || req.headers["x-target-port"] || "443");
  if (!host || !ALLOWED_PORTS.has(port)) {
    ws.close(1008, "Invalid target");
    return;
  }

  const upstream = net.connect({ host, port });
  upstream.on("data", (chunk) => {
    if (ws.readyState === ws.OPEN) ws.send(chunk);
  });
  upstream.on("end", () => ws.close(1000));
  upstream.on("error", () => ws.close(1011));

  ws.on("message", (data, isBinary) => {
    if (isBinary) upstream.write(data);
  });
  ws.on("close", () => upstream.destroy());
});

server.listen(PORT, "0.0.0.0");
```

2. Deploy with timeout suitable for persistent streams:

```bash
gcloud run deploy bootfi-wss-relay \
  --source . \
  --region europe-west4 \
  --allow-unauthenticated \
  --timeout 3600 \
  --set-env-vars RELAY_TOKEN="<your-strong-random-token>"
```

## Adding to BootFI

1. Open **Узлы → Добавить узел → WSS Relay** (or **Импортировать** and paste `wss://your-relay.example/tunnel`).
2. Enter your `wss://` URL and optional Bearer auth token (stored encrypted in Android Keystore).
3. Keep the node enabled: BootFI Diagnostics (`Profiles -> Calibrate`) will automatically test `WssRelay` fallback for domains that fail Direct DPI and Smart DNS (such as geo-blocked AI services), or you can assign the node directly inside a domain profile rule.

---

## Option C: XHTTP (`packet-up` / `stream-one`) + `CensorLess` Live Migration

BootFI's `NodeKind::XhttpRelay` supports STMS-sized uplink chunks (`<= 12 KiB`), optional asymmetric `download_url`, HTTP/2 (`h2`), and live rotation via the `X-Bootfi-Migrate-Url` response header (strictly validated `https://` non-private URL).

Minimal Node.js server compatible with **IBM Cloud Code Engine** (Knative, permanent free tier, up to 24 h timeout), **Render** (Docker, 100 GB egress), or **Vercel Functions** (WebSockets GA; `<= 4.5 MB` body limit aligns cleanly with BootFI's `12 KiB` chunks):

```js
import http from "node:http";
import net from "node:net";

const PORT = Number(process.env.PORT || 8080);
const TOKEN = process.env.RELAY_TOKEN || "";
const MIGRATE_URL = process.env.MIGRATE_URL || ""; // optional CensorLess rotation hint
const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);
const sessions = new Map();

function getSession(sid, host, port) {
  let s = sessions.get(sid);
  if (!s) {
    const sock = net.connect({ host, port });
    s = { sock, chunks: [], waiters: [], closed: false };
    sock.on("data", (buf) => {
      if (s.waiters.length) s.waiters.shift()(buf);
      else s.chunks.push(buf);
    });
    const finish = () => {
      s.closed = true;
      while (s.waiters.length) s.waiters.shift()(null);
      sessions.delete(sid);
    };
    sock.on("end", finish);
    sock.on("error", finish);
    sessions.set(sid, s);
  }
  return s;
}

http.createServer((req, res) => {
  if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) {
    res.writeHead(401).end();
    return;
  }
  if (MIGRATE_URL) res.setHeader("X-Bootfi-Migrate-Url", MIGRATE_URL);
  const u = new URL(req.url || "/", "http://localhost");
  const sid = (u.searchParams.get("sid") || req.headers["x-session-id"] || "").toString();
  const host = (u.searchParams.get("dst") || "").toString().trim();
  const port = Number(u.searchParams.get("port") || "443");
  if (!sid || !host || !ALLOWED_PORTS.has(port)) {
    res.writeHead(403).end();
    return;
  }
  const s = getSession(sid, host, port);
  if (req.method === "POST") {
    req.on("data", (chunk) => s.sock.write(chunk));
    req.on("end", () => {
      if (u.searchParams.get("close") === "1") s.sock.end();
      res.writeHead(204).end();
    });
    return;
  }
  if (req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    (async () => {
      while (!res.destroyed) {
        const buf = s.chunks.shift() ?? await new Promise((r) => {
          if (s.closed) r(null); else s.waiters.push(r);
        });
        if (!buf) break;
        res.write(buf);
      }
      res.end();
    })();
    return;
  }
  res.writeHead(405).end();
}).listen(PORT, "0.0.0.0");
```

### Deployment Platform Guidance (Late 2026)

| Platform | Status | Notes |
| --- | --- | --- |
| **Cloudflare Workers / R2** | Recommended | 100k req/day free; R2 gives 10 GB / 0 egress for `XDRIVE` S3 SigV4. Watch carrier 16 KB throttling (enable outer desync / clean Anycast edge). |
| **IBM Cloud Code Engine** | Recommended | Permanent free tier (`100k vCPU-s`, `200k GB-s`, `100k req/mo`), corporate ASN reputation, timeouts up to 24 h. |
| **Vercel Functions (WS GA)** | Good for bursts | WebSockets GA since Oct 2026, 100 GB/mo free, 300 s timeout, 4.5 MB body cap (fits BootFI STMS `12 KiB` chunks). |
| **Render** | Good backup | 750 h/mo, 100 GB egress, sleeps after 15 min idle (~1 min cold start). |
| **Google Cloud Run** | Good | Full WebSocket + raw TCP egress (`--timeout 3600`). |
| **Deno Deploy / Val Town** | **Avoid (sunsetting)** | Deno Deploy shuts down April 2027; Val Town moved read-only Dec 2026. |
| **Koyeb / HF Spaces / Serv00** | **Avoid** | Koyeb dropped free tier; HF Docker Spaces require Pro; Serv00 ToS bans proxy/VPN/tunneling. |
