# BootFI Universal Personal Cloudflare Worker (`personal-gateway`)

Единый персональный шлюз на Cloudflare Workers (**deploy once → manage all roles in BootFI**).

> **Важно (Cloudflare Trust & Safety):** на бесплатных поддоменах `*.workers.dev` автоматические фильтры Cloudflare помечают скрипты с `cloudflare:sockets` и VLESS-прокси жалобами `Network abuse received regarding your site`.
> Поэтому **режим по умолчанию в автодеплое BootFI** использует чистый zero-socket модуль [`src/index_service.js`](./src/index_service.js):
> - **ZERO** `cloudflare:sockets`, `net_guard.js`, `relay_vless.js`, `/tunnel`, `/vless`, `/xhttp`.
> - Только безопасные функции: DoH (`/dns-query/<subtoken>`), Telegram WS (`/apiws/<subtoken>` с обязательным `TG_REQUIRE_SECRET=true`), E2EE-синхронизация (`/sync/profile`), Diag Beacon (`/diag/*`), ASN priors (`/v2/*`), зеркало обновлений (`/updates/*`) и TURN (`/turn/credentials`).
> - Строгая авторизация (`STRICT_AUTH=true`) и нейтральный `404 Not Found` на `/`, `/health` и все неаутентифицированные запросы + случайное нейтральное имя `edge-sync-<6hex>`.
> - Для полного TCP/WSS-туннелирования используйте свой домен (Custom Domain) или zero-dependency шаблон [`workers/container-relay/`](../container-relay/README.md) (Google Cloud Run, IBM Cloud Code Engine, Render или VPS).

## Возможности (эндпоинты)

| Путь | Назначение | Требуемые биндинги |
| --- | --- | --- |
| `GET /health` | Публичная проверка доступности и привязанных ресурсов | — |
| `GET /capabilities` | Аутентифицированная авто-проверка возможностей и edge (`asn`/`country`/`colo`) | `RELAY_TOKEN` |
| `WS /tunnel?dst=<host>&port=<port>[&proxyip=...]` | WSS-to-TCP релей (поддержка `dst`, `host`, `X-Target-Host` и fallback `?proxyip=` для сайтов за CF) | `RELAY_TOKEN` |
| `WS /apiws` или `/apiws/<tg_sub_token>` | Telegram WebSocket Relay (allowlist `*.web.telegram.org`) | опц. `TG_REQUIRE_SECRET=true` |
| `WS /vless[?proxyip=...]` | VLESS v0 over WS (TCP + DoH для UDP/53; UUID из `VLESS_UUID` или детерминированно из `RELAY_TOKEN`) | `RELAY_TOKEN` / `VLESS_UUID` |
| `POST /xhttp?dst=...&port=...` | Stateless HTTP/2 `stream-one` XHTTP + опциональный `X-Bootfi-Migrate-Url` | `RELAY_TOKEN` |
| `GET+POST /xhttp?sid=...&seq=...` | Stateful HTTP/1.1 `packet-up` XHTTP через `GatewaySessionDO` | `RELAY_TOKEN`, `SESSION_DO` |
| `PUT/GET/DELETE /xdrive/{dir}/{sid}/{slot}` | `BXD1` ring-buffer релей через `GatewaySessionDO` | `RELAY_TOKEN`, `SESSION_DO` |
| `POST/GET /dns-query` или `/dns-query/<doh_sub_token>` | Личный DoH (RFC 8484) с `DOH_BLOCKLIST` (NXDOMAIN) | `RELAY_TOKEN` / `DOH_SECRET` |
| `GET /diag/meta`, `/diag/20kb`, `WS /diag/ws` | Edge-маяк диагностики (ASN/colo/TLS + тест 16 KB шейпинга) | — |
| `POST /v2/telemetry`, `GET /v2/coverage`, `GET /v2/priors` | Персональная анонимная телеметрия v2 и агрегация лучших `strategy_ir` по ASN | `SESSION_DO` и/или `GATEWAY_BUCKET` |
| `GET /updates/latest`, `/updates/releases`, `/updates/asset/<tag>/<file>` | Зеркало релизов GitHub (стриминг без буферизации, локальная проверка SHA-256 и подписи APK сохраняется) | `RELAY_TOKEN` |
| `POST /turn/credentials` | Временные креды Cloudflare Realtime TURN (для UDP-голоса) | `RELAY_TOKEN`, `CF_TURN_TOKEN_ID`, `CF_TURN_API_TOKEN` |
| `PUT/GET/DELETE /sync/profile` | Zero-knowledge хранилище E2EE-снимка профиля (PBKDF2 + AES-256-GCM на клиенте) | `RELAY_TOKEN`, `GATEWAY_BUCKET` или `GATEWAY_KV` |
| `GET /bootstrap/latest`, `GET /proxy-pool` | Зеркало подписанного bootstrap и списка публичных ProxyIP | `GATEWAY_KV` / `GATEWAY_BUCKET` |

## Деривация суб-токенов (совпадает байт-в-байт с Kotlin)

Чтобы мастер-секрет `RELAY_TOKEN` никогда не попадал в JSON профиля (`dns.url`, `telegram_ws_relay_url`, `vless.uuid`):
- DoH path secret: `sha256_hex("bootfi-doh-v1:" + RELAY_TOKEN).slice(0, 24)`
- Telegram WS path secret: `sha256_hex("bootfi-tg-v1:" + RELAY_TOKEN).slice(0, 24)`
- VLESS UUID (если `VLESS_UUID` не задан): первые 16 байт `sha256("bootfi-vless-uuid-v1:" + RELAY_TOKEN)` с маской RFC 4122 v4 (`bytes[6] = (bytes[6] & 0x0f) | 0x40; bytes[8] = (bytes[8] & 0x3f) | 0x80`).

## Способ 0 — Автодеплой прямо из приложения BootFI (рекомендуется)

Откройте мастер подключения Cloudflare Worker в BootFI (`+ Worker / Прокси` → **Универсальный CF Worker** → **Автодеплой через API**):

1. Нажмите **«Создать токен в Cloudflare»** — откроется предзаполненная страница Dashboard с минимальными правами: `Account Settings: Read`, `Workers Scripts: Edit`, `Workers KV Storage: Edit`.
2. Скопируйте выданный API-токен и вставьте его в BootFI (токен живёт только в памяти на время деплоя и **нигде не сохраняется**).
3. Приложение автоматически проведёт 7 стадий: проверка токена и аккаунта → проверка/создание `workers.dev`-поддомена → создание бесплатного KV `bootfi-personal-gateway-kv` для E2EE-синхронизации (не требует карты, в отличие от R2) → загрузка всех 10 ES-модулей и SQLite DO `GatewaySessionDO` → установка `RELAY_TOKEN` → включение `workers.dev` → проверка `/capabilities` и маяка `20 КБ`.
4. Позже код воркера обновляется в один клик из футера **«Настройки Cloudflare Worker»** (режим обновления сохраняет существующий `RELAY_TOKEN` и роли).

Если сеть режет Cloudflare по правилу 16 КБ на стадии 4, BootFI автоматически обходит ограничение в два слоя: сначала направляет запросы через встроенный Rust DPI-обход и активные внешние узлы (несмотря на исключение самого BootFI из `VpnService`), а при сетевом обрыве загрузки включает **KV-staged сборку** (6 КБ чанки в KV + временный `~2.3 КБ` установщик на edge Cloudflare, удаляемый сразу после установки). Если `api.cloudflare.com` заблокирован полностью, включите внешний узел или используйте резервную кнопку `Deploy to Cloudflare` (GitHub) / Wrangler CLI ниже.

## Быстрый деплой (Wrangler CLI)

```bash
cd workers/personal-gateway
npx wrangler login
npx wrangler secret put RELAY_TOKEN
# Опционально для Realtime TURN (UDP-голос):
# npx wrangler secret put CF_TURN_TOKEN_ID
# npx wrangler secret put CF_TURN_API_TOKEN
npx wrangler deploy
```

## Локальные тесты (Node.js ≥ 20, без npm-зависимостей)

```bash
node --test workers/personal-gateway/test/gateway.test.mjs
```
