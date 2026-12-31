# Telegram WebSocket Relay (Cloudflare Worker)

When a mobile carrier blocks all Telegram DC IP ranges (`149.154.*`, `91.108.*`, `95.161.76.100`) at the network layer (L3 IP drop on ports `443`, `5222`, and `80`), local TCP desync packets cannot reach `kws*.web.telegram.org` directly because SYNs are dropped before a connection can open.

Configuring a personal **Cloudflare Worker** WebSocket relay routes only your Telegram WebSocket bridge (`wss://.../apiws?dst=kws*.web.telegram.org`) through Cloudflare edge IPs—and BootFI automatically applies its Wave 1 / Wave 2 TLS desync engine to the Cloudflare connection if your mobile operator also inspects TLS SNI!

> **English & Russian guide** · [BootFI README](../README.md) · For the **all-in-one personal Cloudflare Worker** (including `/apiws/<secret>` with derived sub-token auth), see [`workers/personal-gateway/`](../workers/personal-gateway/README.md).

---

## Быстрая настройка (RU)

1. Откройте [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **Create Worker** (бесплатный тариф Free включает 100 000 запросов в сутки, этого хватает с большим запасом).
2. Вставьте код `_worker.js` ниже и нажмите **Deploy**.
3. Скопируйте выданный URL вида `https://my-tg-relay.example.workers.dev`.
4. В **BootFI** перейдите в **Система → Автоподбор и сеть → Telegram WS Relay**, вставьте URL и нажмите **Сохранить**.
   - **Важно:** в самом приложении Telegram **не нужно** прописывать никаких прокси — BootFI прозрачно перехватывает трафик DC и сам переключается на релей при IP-блокировке на мобильной сети.
   - На домашнем Wi-Fi BootFI сначала подключается напрямую к шлюзам Telegram для минимальной задержки.

## Quick Setup (EN)

1. Open [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **Create Worker** (the Free tier allows 100,000 requests/day).
2. Paste `_worker.js` below and click **Deploy**.
3. Copy your Worker URL (e.g. `https://my-tg-relay.example.workers.dev`).
4. In **BootFI**, open **System → Strategy & Network → Telegram WS Relay**, paste the URL, and tap **Save**.

---

## `_worker.js` (Strict `*.web.telegram.org` Allowlist)

Only WebSocket upgrades to valid official `*.web.telegram.org` WebSocket subdomains are forwarded; all other hosts and paths return `403` / `404` so your Worker cannot be abused as an open proxy. When deployed via [`workers/personal-gateway/`](../workers/personal-gateway/README.md), BootFI uses a secret path `/apiws/<derived-sub-token>` so the Telegram WebSocket handshake does not require sending `RELAY_TOKEN` in headers or storing it in `ProfileConfig`.

```javascript
const ALLOWED_DST_RE = /^(?:[kz]ws[1-5](?:-1)?|pluto|venus|aurora|vesta|flora)\.web\.telegram\.org$/i;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname !== '/apiws') {
      return new Response('Not found', { status: 404 });
    }
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }
    const rawDst = (url.searchParams.get('dst') || request.headers.get('X-Target-Host') || 'kws2.web.telegram.org').trim();
    if (!ALLOWED_DST_RE.test(rawDst)) {
      return new Response('Forbidden target', { status: 403 });
    }
    const targetUrl = `https://${rawDst}/apiws`;
    const headers = new Headers(request.headers);
    headers.set('Host', rawDst);
    headers.set('Origin', 'https://web.telegram.org');
    headers.delete('X-Target-Host');
    return fetch(targetUrl, {
      method: request.method,
      headers,
    });
  },
};
```
