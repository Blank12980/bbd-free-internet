# Serverless WSS Relay (Cloudflare Workers & Google Cloud Run)

`NodeKind::WssRelay` (`wss://` relay node) forwards TCP traffic from BootFI over an encrypted WebSocket-over-TLS (`WSS`) connection to a personal serverless endpoint. This helps when DPI blocks direct TLS/QUIC or when an origin service rejects your mobile/home ISP IP due to geo-blocking (`ORIGIN_GEO_OR_WAF`).

## Protocol Contract

BootFI connects via WebSocket (`wss://.../tunnel?...`) and negotiates one target TCP connection per WebSocket stream:

- **Target host & port**: passed in query parameters (`?host=<hostname>&port=<port>`) and headers (`X-Target-Host`, `X-Target-Port`).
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
}

const ALLOWED_PORTS = new Set([80, 443, 5222, 8443]);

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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    if (env.RELAY_TOKEN) {
      const auth = request.headers.get("Authorization") ?? "";
      if (auth !== `Bearer ${env.RELAY_TOKEN}`) {
        return new Response("Unauthorized", { status: 401 });
      }
    }

    const url = new URL(request.url);
    const host = (url.searchParams.get("host") || request.headers.get("X-Target-Host") || "").trim();
    const port = Number(url.searchParams.get("port") || request.headers.get("X-Target-Port") || "443");

    if (!host || isPrivateOrLoopbackHost(host) || !ALLOWED_PORTS.has(port)) {
      return new Response("Forbidden target", { status: 403 });
    }

    const [client, server] = Object.values(new WebSocketPair());
    server.accept();

    const socket = connect({ hostname: host, port });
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
  const host = (u.searchParams.get("host") || req.headers["x-target-host"] || "").toString().trim();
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
