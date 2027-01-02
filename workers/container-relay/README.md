# BootFI Container Relay (`workers/container-relay`)

Zero-dependency Node.js 22 authenticated WebSocket-to-TCP relay (`/tunnel`).
Use this template instead of `cloudflare:sockets` on `*.workers.dev` to avoid Cloudflare Trust & Safety automated abuse flags.

## Features
- Pure Node.js standard library (`http`, `net`, `crypto`) — no `npm install` needed.
- Strict `Authorization: Bearer <RELAY_TOKEN>` auth on `/health`, `/capabilities`, and `/tunnel`.
- Neutral plain-text `404 Not Found` on `/` and any unauthenticated/unknown path.
- Strict SSRF private/loopback/metadata IP guard and port allowlist (`ALLOWED_PORTS=80,443,5222,8443`).
- Non-root Alpine Docker image honoring `$PORT`.

## Environment Variables
- `RELAY_TOKEN` (required, ≥ 8 random chars)
- `PORT` (default `8080`)
- `ALLOWED_PORTS` (default `80,443,5222,8443`)

## Deploy Options

### 1. Google Cloud Run
```bash
gcloud run deploy edge-relay \
  --source workers/container-relay \
  --region europe-west1 \
  --allow-unauthenticated \
  --set-env-vars RELAY_TOKEN="<your-strong-random-token>"
```

### 2. IBM Cloud Code Engine
```bash
ibmcloud ce application create \
  --name edge-relay \
  --build-source workers/container-relay \
  --port 8080 \
  --env RELAY_TOKEN="<your-strong-random-token>"
```

### 3. Render / Fly.io / Self-Hosted VPS (Docker)
```bash
docker build -t bootfi-container-relay workers/container-relay
docker run -d --restart unless-stopped -p 8080:8080 \
  -e RELAY_TOKEN="<your-strong-random-token>" \
  bootfi-container-relay
```
Put a TLS reverse proxy (Caddy/nginx) or platform HTTPS endpoint in front and configure the `wss://<host>/tunnel` URL + Bearer token in BootFI.

## Local Tests
```bash
node --test workers/container-relay/test/server.test.mjs
```
