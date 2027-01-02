# Расширенные транспорты и механизмы обхода (BootFI v1.3+)

Документ описывает расширенные протоколы и транспорты, реализованные в BootFI поверх чистого Rust-ядра (`Apache-2.0`) и Android `VpnService` (без root). Все новые сетевые функции подчиняются строгим инвариантам: `protect(fd)` вызывается строго **до** `connect()`/`bind()`, приватные/LAN-адреса блокируются (SSRF-защита), секреты хранятся только в `AndroidKeyStore`, а схема профиля сохраняет обратную совместимость (`SUPPORTED_SCHEMA_VERSION = 1`).

## 1. Общие транспорты 1-го и 2-го эшелонов

| Узел / модуль | Протокол и назначение | Ключевые особенности |
| --- | --- | --- |
| `Vless` (`vless.rs`, `reality.rs`) | VLESS v0 (`TCP`, `REALITY`, `WS`, `XHTTP` H2/H1.1, UDP) | Имперсонация TLS 1.3 ClientHello (`Firefox`/`OkHttp`/`Chrome`), RFC 7685 SNI Push-Out (>1460 Б MSS), проверка Ed25519 `CertificateVerify` (RFC 8446 §4.4.3), отклонение `HelloRetryRequest`, H2 flow control (`reserve_capacity`) |
| `XhttpRelay` (`xhttp.rs`) | `XHTTP` (`packet-up` / `stream-one`) | H2 `stream-one` до H1 fallback, перехват заголовка миграции `X-Bootfi-Migrate-Url` и `RelayUrlRotator` с `backup_urls` failover ([шаблон сервера](serverless-relay.md)) |
| `WssRelay` (`wss_relay.rs`) | WebSocket over TLS | Поддержка `backup_urls`, clean-edge failover и каскад внешнего DPI-desync |
| `Hysteria2` (`hysteria2.rs`) | QUIC / HTTP/3 (`quinn` + `h3`) | `SalamanderUdpSocket` (BLAKE2b-256 + 8 Б salt + port hopping, GSO/GRO выключены), опциональный `pin_sha256_hex`, аутентификация `POST https://hysteria/auth` (статус `233`), TCP `0x401` varint, QUIC-датаграммы UDP |
| `Warp` (`warp.rs`, `masque.rs`) | Cloudflare WARP / MASQUE H3 | 1-тап регистрация бесплатного аккаунта через `nativeRegisterWarpAccount`, скан anycast-адресов (`JoinSet`), WireGuard/AWG L3 dispatch и RFC 9298 `CONNECT-UDP` over HTTP/3 (`H3UdpTunnel`) |
| `TrustTunnel` (`trusttunnel.rs`) | HTTP/3 / HTTP/2 `CONNECT` | Режим `Auto` (H3 → H2 fallback) и Basic-авторизация |
| `AnyTls` (`anytls.rs`) | AnyTLS v2 mux | Кадры `CMD_WASTE..CMD_SERVER_SETTINGS`, SHA-256 аутентификация, схема паддинга и UoT UDP |
| `TurnRelay` (`turn_relay.rs`) | RFC 5389/5766/8656 TURN (UDP/TCP/TLS) | Чисто-Rust MD5 long-term key + HMAC-SHA1 `MESSAGE-INTEGRITY`, `Allocate` (401 challenge), `CreatePermission`, `ChannelBind`, `Refresh`, `TurnUdpAllocation` |
| `WebRtcSfu` (`webrtc_sfu.rs`) | E2E DataChannel через WSS-сигнализацию | Чистый Rust (`ring` X25519 + ChaCha20-Poly1305) поверх защищённого `LiveKitWs` / `GenericWebSocket` без C-зависимостей |
| `WebTunnel` (`webtunnel.rs`) | Covert-path WS-over-HTTPS | Скрытый путь, внешний desync, CF clean-edge fallback и предпросмотр SNI Push-Out |
| `DnsTunnel` (`dns_tunnel.rs`) | Зашифрованный non-root DNS-туннель | Транспорты DoH/DoT/UDP/`Tcp` (:53), записи `TXT` (16), `HTTPS` (65), `AAAA` (28), `DnsArqSession` (окно 8, SACK-маска, адаптивный RTO, OOO-сборка) |
| `XdriveRelay` (`xdrive.rs`) | Безадресный объектный ring-buffer | Шаблоны `{slot}`/`{sid}`, чистый Rust AWS S3 `SigV4` (`ring` HMAC-SHA256) и E2E-шифрование `X25519 + ChaCha20-Poly1305` |
| `ProxyPool` (`proxy_pool.rs`) | Внешние списки `ProxyIP` / `EdgeTunnel` / `HttpProxyList` / `SubscriptionUriList` | Ранжирование здоровья в `ProxyIpPoolCache`, конкурентный `JoinSet` urltest и разбор plain/base64 URI-подписок ([GitHub Actions шаблон](proxy-aggregator-workflow.md)) |
| `AmneziaWG` (`wireguard.rs`) | WireGuard + обфускация 1.0/2.0/3.1 | `s3`/`s4`, диапазоны `h1..=h4`, CPS-сигнатуры `i1..=i5` с проверкой непересечения диапазонов |

## 2. Изоляция `W.A.T.E.R.` (`wasmi 0.42.1`)

`NodeKind::WasmTransport` требует явного согласия `allowSignedWasmTransports` и обязательной отсоединяемой 64-байтной подписи Ed25519 (`ring`) по pinned-ключам, лимит памяти `<= 16 MiB` и счётчик инструкций `fuel_per_call`:

- **`byte_filter` (по умолчанию):** строго zero-import песочница (любой импорт отклоняется с `TransportError::Auth`).
- **`water_v1`:** capability-restricted ABI с 5 разрешёнными импортами модуля `water`:
  - `dial_upstream() -> i32` — не более одного защищённого TCP-соединения (`protect(fd)` до `connect_timeout`) строго к заранее валидированному non-private `upstream_url`;
  - `sock_write(handle, ptr, len) -> i32` (до 32 КиБ);
  - `sock_read(handle, ptr, cap) -> i32` (до 32 КиБ с конечным таймаутом);
  - `sleep_ms(ms) -> i32` (0..=2000 мс);
  - `random_bytes(ptr, len) -> i32` (до 4096 Б через `ring::rand::SystemRandom`).
- Любой импорт вне этого списка отклоняется (`Auth`); выполнение `water_v1` всегда изолировано в `tokio::task::spawn_blocking`.

## 3. Подписанный bootstrap (`CenPush` / UnifiedPush) и каскад

- Модуль `core/bootfi-transport/src/bootstrap.rs` определяет каскад получения подписанных обновлений маршрутов:
  `DohWithDesync -> CfEdge -> WebTunnel -> DnsTunnel -> LocalOrbotSocks5 -> UnifiedPushCache`.
- `UnifiedPushReceiver` (`org.bootfi.android.service.UnifiedPushReceiver`) работает без Google Play Services, строго гейтирован локальным согласием `allowUnifiedPushBootstrap` и проверяет подпись Ed25519 через Rust JNI (`NativeEngine.nativeVerifySignedBootstrap` на базе `ring`, совместимо с Android API 29+).

## 4. Опциональный drop-in хук `URnetworkSdk.aar`

Основной репозиторий и CI не содержат Go/MPL-библиотек. При желании пользователь может локально поместить `URnetworkSdk.aar` в `android/app/libs/` и включить согласие `allowExternalUrnetworkSdk`. `UrNetworkBridge` проверяет наличие `com.bringyour.sdk.Sdk` через безопасную рефлексию и возвращает `Availability.NotBundled`, если архив не добавлен.

## 5. Адаптивный выбор стратегий и DPI-лаборатория

- `DesyncStrategyCache` (`local_compat/cache_pacer.rs` + `local_compat/scoring.rs`) координирует общий поиск по хосту с RAII-guard `in_flight`, разделением `provisional`/`confirmed` победителей, пределом `<= 10` рукопожатий за 10 с (`<= 2` активных поисковика + `Notify`) и байесовским ранжированием семейств/стратегий с периодом полураспада 24 ч и мягкими приорами (вес внешних приоров `/v2/priors` ограничен `<= 6`). По умолчанию `BootFI-Nano` отключён в живом трафике (`search_flags.nano_live_enabled = false`) до подтверждения на holdout-выборке.
- `LocalDesyncMutator` и мутатор `StrategyIr` (`select_exploration_ir_candidate`) используются в исследовательском режиме AutoTune (`research_exploration = true`) для ограниченного перебора параметров после провала стандартного каталога.
- Каталог `LocalCompat` покрывает все 49 стратегий (`WAVE1_STRATEGIES` 12 + `WAVE2_STRATEGIES` 37 = `AUTO_CHAIN` 49), включая `FakeTtlWhitelist` (`local_compat/ttl_probe.rs`: полный клон ClientHello с разрешённым SNI, измеренный `TTL = clamp(hops - 2, 2, 16)` с проверкой асимметричного маршрута, пропуском при `< 4` хопах и отказом от старых заглушек `< 75` Б).
- `quic_probe.rs` и `quic_sni.rs` поддерживают независимую проверку `probe_quic_ooo_crypto`, `probe_quic_decoy_v2` и `probe_quic_fake_crypto` (`rewrite_quic_initial_with_fake_crypto`: подмена хвостового `PADDING` в пределах MTU, сохранение сцепленных пакетов, детерминированный байт-поток по DCID в пределах буфера 4096 Б RFC 9000 §7.5), заполняя `QuicEvidence.{ooo_crypto_ok, decoy_v2_ok, fake_crypto_ok}`.
- `bootfi-bench::dpi_lab` дополнен профилем `DpiProfile::StrictWhitelist`, симулятором потерь/перестановки `LossyUdpPipe` и метриками скрытности `shannon_entropy`, `mean_popcount` и `ml_surrogate_auc` (Mann-Whitney U / ROC-AUC).

## 6. Смежные руководства

- [Serverless WSS/XHTTP Relay (Cloudflare Workers / Cloud Run)](serverless-relay.md)
- [GitHub Actions агрегатор подписанных подписок](proxy-aggregator-workflow.md)
- [Telegram CF Worker Relay](telegram-cf-worker.md)
