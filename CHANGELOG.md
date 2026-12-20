# История изменений (Changelog)

Все заметные изменения проекта **BootFI** фиксируются в этом файле. Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), нумерация версий следует [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.4.3] - 2026-12-20

### Безопасность
- **Политики и маршрутизация (`bootfi-model`, `bootfi-policy`, Android):**
  - Закрыт обход `MandatoryTunnel`, `MandatoryNode`, `allow_direct=false`, `default_rule=Blocked` и `Strict` Kill Switch через доменные профили и `DomainRouteAction::Auto`; для `AppOwner::Unknown` локальная UDP-совместимость разрешена только при явном допуске прямого выхода и вне порта 53.
  - Ужесточён `NodeKind::is_protected_tunnel()` (проверка непустого ключа REALITY / `peer_pubkey_hex` у `WebRtcSfu`, отказ считать незакреплённый `Hysteria2.insecure=true` защищённым туннелем) и синхронизирован legacy `PolicyDryRunEvaluator`.
  - Расширены `is_private_or_lan_ip()` (`198.18.0.0/15`, `240.0.0.0/4`, `::/96`, `::ffff:0:0:0/96`, `2002::/16`, `fec0::/10`) и `has_dns_rebinding_answer()` (`SVCB`/`HTTPS` hints и fail-closed при ошибке парсинга ответа).
  - Усилена SSRF- и DNS-изоляция транспортов (`resolve_public_host_protected`, фильтрация буквальных приватных IP, запрет `ws://`/`http://` вне loopback-тестов через feature `test-loopback`, same-origin проверка `X-Bootfi-Migrate-Url`, защита от CRLF-инъекций в VLESS WS и DoH, проверка `Sec-WebSocket-Accept`).
  - Исправлена изоляция `SecretRef` при импорте профилей (`XdriveRelay.s3SecretKeyRef`, `ProxyPool.vlessUuidRef`), добавлен `android:dataExtractionRules` (API 31+), маскирование всех секретов новых узлов через `PasswordVisualTransformation` и consent-gate на пробы узлов с экспортом только секретов проверяемого узла.
  - В `bootfi-jni` добавлено зануление строк секретов (`zeroize`), локальные JNI-фреймы, `clear_jni_exception`, `catch_unwind` на `nativeCancelDiagnostics` и проверка `Arc::ptr_eq` при сбросе отмены диагностики.
- **Криптография и песочницы (`bootfi-transport`):**
  - `REALITY`: добавлен `ed25519` (`0x0807`) в `signature_algorithms`, отклонение нулевого общего секрета X25519, лимит `hs_buf <= 64 KiB`, полная проверка `ServerHello` (включая `HelloRetryRequest`), обработка фатальных TLS-алертов.
  - `XDRIVE`: подключены `S3SigV4`, шаблоны `{sid}` и контекстно-связанное E2E AEAD (`bootfi-xdrive-e2e-v2` с `sid`/`dir`/`seq`/`fin` в KDF и AAD) с отклонением нулевого ключа X25519.
  - `TurnRelay`: добавлены нативный TCP/TLS фрейминг RFC 5766 §11.5, подключённые UDP-сокеты, проверка `tx_id`/`MESSAGE-INTEGRITY`, отклонение приватных `peer_addr`, периодический `refresh()` и аутентифицированная проверка в `probe_turn_relay`.
  - `WasmTransport`: отключён `MULTI_MEMORY`, заданы лимиты `.memories(1)` и `.table_elements(4096)`, общий deadline и списание fuel в `sleep_ms`, асинхронный DoH-резолв, вынос `ByteFilter::instantiate` в `spawn_blocking` и потоковый мост `WaterV1` (`connect_wasm_transport_with_arc`).
  - `ProxyPool`: разделены секреты `source_auth_token` и `vless_uuid`, исправлен парсинг `@` после `#`/`?`/`/`, строгая LDH-валидация и сохранение query-параметров (`?proxyip=`) в `wss_relay`.
  - `WARP`: скрыт `private_key_b64` в `Debug` + `ZeroizeOnDrop`, безопасный парсинг chunked/IPv6 ответов при регистрации, реальная WG/MASQUE проверка в `probe_warp_node`.

### Исправлено
- **Транспорты (`bootfi-transport`):**
  - `MASQUE H3`: включены `enable_extended_connect(true)` и `Protocol::CONNECT_UDP`, убран преждевременный read-таймаут из `H3UdpTunnel::recv`, `401`/`407` классифицируются как `Auth`.
  - `TrustTunnel` / `VLESS` / `XHTTP`: добавлен ALPN `h2`, удержание `SendRequest` и чтение multi-chunk `Buf` в H3, реализован `poll_shutdown`, добавлен `connect_trusttunnel_udp`, исправлена классификация QUIC TLS-ошибок (`TlsCert`), таймауты `h3::client::new`/`finish` и общий `base_root_store()`.
  - `Hysteria2`: учёт `UDP_GRO=0`/`stride` в `SalamanderUdpSocket`, `usize::try_from` для varint, сборка/фрагментация UDP-датаграмм, вызов `advance_hop_port()`.
  - `VlessUdpTunnel` / `AnyTlsUdpTunnel`: cancel-safe буферизация `BytesMut`, исправлен заголовок UoT v2 в AnyTLS, ограничение и flush `CMD_HEART_REQUEST`, TLS-проба `probe_anytls`.
  - Устранены дедлоки backpressure в `AsyncWrite` (`REALITY`, `VLESS`, `AnyTLS`, `WebRTC SFU`, `WasmTransport`) и waker-deadlock / busy-spin в `poll_flush`/`poll_shutdown` (`DnsTunnel`, `XHTTP`, `XDRIVE`), исправлены trailers в `ChunkedDecoder`, `checked_add` в `decode_xdrive_frame`, wraparound `u32` в `DnsArqSession` (и подключение ARQ в воркере), `AmneziaWG` коллизии `S3`/CPS `<= 1400B`/буферы MTU, `frame_pacing_ms` в `WebRtcSfu`, `sni_push_out` в `WebTunnel`, `allow_ipv6` и `net_gen`/порты в кэшах GFE/WhatsApp VIP/Cloudflare Edge.
- **Движок и JNI (`bootfi-engine`, `bootfi-jni`):**
  - Подключён DNS поверх `XdriveRelay`, `WasmTransport`, `ProxyPool`, `DnsTunnel`, `WebRtcSfu`, `Warp(MasqueH3)` и TCP/53 rewrite для `WireGuard`/`WARP`; подключены `TrustTunnel` UDP и периодический `refresh()` для `TurnRelay`.
  - Исправлен двойной подсчёт `total_up_bytes` в UDP NAT, буферы `pump_*` приведены к `16_384` Б с `flush()`, отсутствующие секреты `Vless`/`Hysteria2`/`AnyTls` возвращают `TransportError::Auth`.
  - В `UpdatePolicy` добавлен сброс `NeedsFix` и `verified` capabilities через `update_policy_with_changed_nodes`, учёт `s3_secret_key_ref` и `vless_uuid_ref`; в `Stop` добавлено отслеживание `dns_tasks` в `JoinSet` и закрытие `writer_task`/TUN до ответа; `nativeStopSession` больше не блокирует JNI-поток при конкурентном `Arc`.
  - Исправлен парсинг не-начальных IPv6 Fragment заголовков и длина цитируемого IPv4-заголовка с опциями в `build_icmp_ptb`.
  - `SystemClock::now_ms()` переведён на монотонный якорь (`OnceLock<(u64, Instant)>`).
- **Android-приложение (`android/`):**
  - Починен Always-On VPN (`VpnService.SERVICE_INTERFACE` в `BootfiVpnService.onStartCommand()`).
  - Устранена поломка serde Rust↔Kotlin на link-local IPv6 DNS (`%scope` отрезается в `NetworkMonitor` и `MainViewModel`), добавлено логирование `false` от `nativeNotifyNetworkChange`.
  - Защищён `UnifiedPushReceiver` от краша на некорректном JSON; при отзыве согласий сначала сохраняются флаги и сбрасывается `bootfi_unifiedpush_bootstrap`, затем вызывается `syncStrategyControlMode()`.
  - Экспорт секретов при старте VPN и диагностике ограничен включёнными узлами (`collectEnabledSecretRefs`) с использованием `partialBundle` при неполных данных; `REBUILD_TUN` сохраняет в `lastKnownGood` исходный `readyProfileRaw`.
  - Исправлены `requiresInTunLanEnforcement()` (`SELECTIVE` и профили без `Direct`/`LocalCompat`), `ConnectionsScreen` (сохранение не-UI полей v1.2–v1.4 через `.copy(...)`, чтение `username` для `TurnRelay`/`TrustTunnel`, бейджи отсутствующих ключей), `ConfigParsers` (полный `rawUserInfo`, согласие на `hy2://?insecure=1`, обязательный `?peer=` для `turn://`, снятие скобок `[ipv6]`), атомарный `deleteNode` с рабочим Undo, лок в `rollbackLastKnownGood`, `applyRecommendedDesync` (`WINCLAMP_MSS_DISORDER -> 88`, `tuningContext`, `knowledgeStore`), `Warp.localIpv6` в `computeEffectiveIpv6`, `ACTION_SYNC_STRATEGY_MODE` на `Dispatchers.IO`, `PolicyStrictnessGuard`, `runCatching` на `ACTION_STOP` в QuickTile и счётчик всех опциональных согласий в `SystemScreen`.

## [1.4.2] - 2026-12-20

### Добавлено
- Опциональная анонимная телеметрия диагностик (`Privacy Center`, по умолчанию выключена): отправляет только обезличенные тайминги проб, класс сервиса, семейство IPv4/IPv6 и результаты стратегий (без доменов, SNI, IP и идентификаторов устройства) батчами в gzip на Cloudflare Worker → R2.
- Поддержка настройки HTTPS-адреса Worker в «Центре приватности» (или через `TELEMETRY_ENDPOINT` при сборке), локальный кольцевой буфер с немедленной очисткой при отзыве согласия и автоматическое ограничение отправки на тарифицируемых сетях.
- В репозиторий добавлен готовый бэкенд `workers/telemetry-ingest/` (Cloudflare Worker + `wrangler.toml` с R2-привязкой `TELEMETRY_BUCKET` и workflow `Deploy Telemetry Worker`).

## [1.4.1] - 2026-12-20

### Изменено
- Автоподбор проверяет затронутый сервис или функцию отдельно. На главной видны срок повтора, причина ожидания и действия для паузы и возобновления. Детали проверки обновляются на открытом экране и используют общую модель статусов (`serviceTone`/`serviceMessage`/`serviceLabel`) с онбордингом и разделом диагностики.
- Диагностика различает ограничения сервера, запрос входа (включая HTTP 407 от внешнего прокси без лишнего перебора desync), ошибки доступа, временные сбои и неполные ответы. Ответы `429`/`5xx`/`401`/`403`/`407` и `Retry-After` пробрасываются из волн стратегий и внешних узлов с немедленной остановкой перебора. Изменение профиля или состава проверок требует новой проверки памяти сети.

### Исправлено
- Устранена потеря фонового повтора после ручной ошибки; истёкшие сроки пересчитываются, а ручной `PARTIAL` записывает частичное подавление. Отмена защищает от запоздалого результата и не стирает список сервисов. Первая настройка показывает частичную доступность, перечень оставшихся сервисов и общий прогресс.
- Переключение автоматически выбранной стратегии сохраняет действующие подключения. Применение проверяется по ответу движка, при раннем повторном сбое возможен возврат предыдущего маршрута функции, а при близком RTT действует двухминутное удержание от колебаний.
- Исправлена локализация диагностических ошибок HTTP (больше не отображаются как ошибки GitHub), обработка `ACTION_POWER_SAVE_MODE_CHANGED`, троттлинг `ServiceHealthChanged`, двухэтапное подтверждение восстановления и понижение отказавшей основной стратегии при успехе резерва.

## [1.4.0] - 2026-12-19

### Добавлено
- **Транспорты `VLESS` / `REALITY`, `Hysteria2`, `WARP` / `MASQUE H3`, `TrustTunnel`, `AnyTLS` (`bootfi-model`, `bootfi-transport`, `bootfi-policy`, `bootfi-engine`, `bootfi-jni`, Android):**
  - `reality.rs` и `vless.rs`: имперсонация TLS 1.3 ClientHello (`Firefox`/`OkHttp`/`Chrome`), RFC 7685 SNI Push-Out (>1460 Б MSS), XTLS REALITY с проверкой Ed25519 `CertificateVerify` (RFC 8446 §4.4.3), отклонение `HelloRetryRequest`, VLESS v0 (`TCP`/`REALITY`, `WS`, `XHTTP` H2/H1.1, UDP) с H2 flow control.
  - `xhttp.rs` / `wss_relay.rs` / `proxy_pool.rs`: H2 `stream-one` до H1 fallback, перехват `X-Bootfi-Migrate-Url` и `RelayUrlRotator`, `backup_urls` failover, `ProxyIpPoolCache` с конкурентным `JoinSet` urltest и разбор `SubscriptionUriList`.
  - `hysteria2.rs`, `warp.rs`, `masque.rs`, `trusttunnel.rs`, `anytls.rs`: добавлены `quinn 0.11`, `h3 0.0.9`, `h3-quinn 0.0.12` (чистый Rust/ring), `create_protected_quinn_endpoint` (`protect(fd)` до `bind`), Salamander BLAKE2b-256 + port hopping + `pin_sha256_hex`, 1-тап регистрация WARP (`nativeRegisterWarpAccount`), RFC 9298 `H3UdpTunnel`, `TrustTunnel` (H3/H2 `CONNECT`) и `AnyTLS` v2 mux.
- **Каскад 2-го эшелона (`TurnRelay`, `WebRtcSfu`, `WebTunnel`, `DnsTunnel` ARQ/TCP-53/HTTPS RR, `XDRIVE` S3 SigV4 + E2E AEAD):**
  - `turn_relay.rs` (RFC 5389/5766/8656), чисто-Rust `webrtc_sfu.rs` (`ring` X25519 + ChaCha20-Poly1305 DataChannel over WSS), `webtunnel.rs` (covert-path WS-over-HTTPS), `DnsTunnelTransport::Tcp` + `HttpsSvc` (RRType 65) + `DnsArqSession` (окно 8, SACK, адаптивный RTO), S3 `SigV4` и E2E AEAD в `xdrive.rs`.
- **Signed bootstrap (`CenPush` / UnifiedPush), `W.A.T.E.R.` v1, UCB1 MAB и расширенная DPI-лаборатория:**
  - `bootstrap.rs` (6-канальный каскад + `verify_ed25519_bootstrap`), JNI `nativeVerifySignedBootstrap`, `SignedBootstrapVerifier` и GMS-free `UnifiedPushReceiver` (под согласием `allowUnifiedPushBootstrap`).
  - `UrNetworkBridge`: опциональный рефлексионный drop-in хук для локального `URnetworkSdk.aar` (без Go/MPL-артефактов в репозитории и CI).
  - `WasmAbiMode::WaterV1` в `wasm_transport.rs`: capability-restricted импорты `water.{dial_upstream, sock_read, sock_write, sleep_ms, random_bytes}` в `wasmi` на `spawn_blocking`, залоченные на валидированный non-private `upstream_url`.
  - UCB1 multi-armed bandit статистика и `LocalDesyncMutator` в `DesyncStrategyCache`, `probe_quic_ooo_crypto` (`QuicEvidence.ooo_crypto_ok`), `DpiProfile::StrictWhitelist`, `LossyUdpPipe` и stealth-метрики (`shannon_entropy`, `mean_popcount`, `ml_surrogate_auc`) в `bootfi-bench::dpi_lab`.
  - Документация `docs/advanced-transports.md`, `docs/proxy-aggregator-workflow.md` и обновлённый `docs/serverless-relay.md`.

## [1.3.0] - 2026-12-19

### Добавлено
- **Обновлённая модель безопасности расширенных транспортов (`PrivacyConsentState`, `ProfileSanitizer`):**
  - Добавлены 3 локальных opt-in согласия (по умолчанию `false`, не входят в JSON профиля, сбрасываются при `revokeAllOptionalConsents`): `allowSignedWasmTransports`, `allowExternalProxyScrapers`, `allowDnsTunneling`. При выключенных согласиях `ProfileSanitizer.applyConsentMask` отключает узлы `WasmTransport`/`ProxyPool`/`DnsTunnel` только в runtime без изменения профиля на диске.
- **`W.A.T.E.R.`-рантайм подписанных `.wasm` транспортов (`wasmi 0.42.1`, `ring` Ed25519):**
  - Новый модуль `core/bootfi-transport/src/wasm_transport.rs` и `NodeKind::WasmTransport`: обязательная проверка отсоединяемой 64-байтной подписи Ed25519 по pinned-ключам, zero-import песочница без WASI/FS/сети/часов, лимиты памяти (`<= 16 MiB`) и `fuel_per_call`.
- **`AmneziaWG 2.0/3.1` и пулы `ProxyIP` / `EdgeTunnel`:**
  - В `AmneziaWgConfig` (`bootfi-model`, `wireguard.rs`, `BootfiModels.kt`) добавлены backward-compatible поля `s3`, `s4`, диапазоны заголовков `h1_max..=h4_max` и CPS-сигнатуры `i1..=i5` (`<b 0x...>`, `<t>`, `<r N>`, `<rc N>`, `<rd N>`).
  - Новый модуль `core/bootfi-transport/src/proxy_pool.rs` и `NodeKind::ProxyPool` для opt-in HTTPS-списков `ProxyIP` / `EdgeTunnel` / `HttpProxyList` с фильтрацией приватных IP и ограничением `256 KiB` / `512` записей (без недокументированного реверса/скрапинга Opera Proxy).
- **Шифрованный non-root DNS-туннель (`dnstt`/`XDNS`-совместимый, без IP-spoofing):**
  - Новый модуль `core/bootfi-transport/src/dns_tunnel.rs` и `NodeKind::DnsTunnel`: `X25519` + `SHA-256` KDF + `ChaCha20-Poly1305` AEAD поверх RFC 4648 lowercase base32 `IN TXT` запросов (`<= 63` Б метка, `<= 253` Б QNAME) по DoH/DoT/UDP, полностью изолированный от чистого DNS `v1.0.2`.

## [1.2.0] - 2026-12-19

### Добавлено
- **3-уровневый «взломщик замков» в ядре автономного подбора (`bootfi-model`, `bootfi-transport`, `bootfi-engine`, Android):**
  - Добавлены backward-compatible модели `LockLayer` (`whitelist`, `tspu`, `target_site`), `LockLayerState`, поля `active_layers`, `outer_desync_mode`, `edge_ip_override`, `edge_port_override` в `ResolvedDomainStrategy`, а также `whitelist_active` и `layered_unlock_count` в `AvailabilityDiagSummary` и `lockDiagnosis` в `AutoTuneServiceBadge` / `LearnedNetworkStrategy`.
  - В `diagnostics.rs` добавлено глобальное определение режима «белых списков» (`whitelist_active`, контрольный отечественный адрес `77.88.55.242:443` / `ya.ru` при недоступности зарубежных DoH/HTTPS-целей) и многоуровневая композиция стратегий в Stage 5 / `VerifyOnly`: внешний `WssRelay` / `HttpsProxy` / `HttpProxy` / `Socks5` теперь комбинируется с clean-edge IP/alt-port (`is_cloudflare_ip`) и каскадом внешнего DPI-desync без потери предыдущих слоёв при `BothPathAndGeoBlocked`.
  - В `bootfi-engine/src/session.rs` подключены `outer_desync_mode` и валидируемые (non-private) `edge_ip_override`/`edge_port_override` при установке потоков через `WssRelay`, `HttpsProxy`, `HttpProxy`, `Socks5` и `DpiDesync`, а также бережный `HandshakePacer` на повторных попытках к одному SNI.
- **6 новых non-root TCP-стратегий (`local_compat.rs`, `diag_l7.rs`, `diagnostics.rs`, `BootfiModels.kt`, `SystemScreen.kt`):**
  - `early_two_hold`, `early_name_hold`, `tlsrec_micro_16`, `tlsrec_micro_sni_oob`, `disorder_sni_hold`, `fake_ttl_early_name` (с сохранением точного байтового TLS ClientHello transcript).
  - Добавлен `HandshakePacer` в `DesyncStrategyCache` (ограничение всплесков `>= 2` попыток за `400 мс` на одном SNI без задержки обычных подключений).
  - Добавлен `is_cloudflare_ip` в `cloudflare_edge.rs`, расширяющий clean-edge + официальные alt-порты Cloudflare (`443/8443/2053/2083/2087/2096`) на все Cloudflare-hosted сервисы и `WssRelay`.
- **8 новых non-root стратегий и адаптивное ранжирование семейств (`local_compat.rs`, `diag_l7.rs`, `diagnostics.rs`, `session.rs`, `BootfiModels.kt`, `SystemScreen.kt`):**
  - Добавлены `early_two_oob`, `tlsrec_micro_8`, `tlsrec_rand_micro`, `tlsrec_sni_split_hold`, `fake_ttl_micro_sni`, `stms_tiny_split`, `disorder_early_two_oob`, `http_host_micro_split` (с сохранением точного TLS ClientHello transcript для TLS-стратегий и micro-split заголовка `Host:` для plain HTTP/1.1) и хелпер `strategy_uses_tls_record_split`.
  - Введён `StrategyFamily` с трекингом сбоев/успехов по поколениям сети в `DesyncStrategyCache` и функцией `order_wave2_by_family_health` в `diagnostics.rs`: Wave 2 и retry-план `BootfiSession` ставят нескомпрометированные семейства обхода выше уже упавших.
- **Транспорты `XHTTP` и `XDRIVE` (`bootfi-model`, `bootfi-policy`, `bootfi-transport`, `bootfi-engine`, `bootfi-jni`, Android):**
  - Добавлены `NodeKind::XhttpRelay(XhttpRelayConfig)` (`SplitHTTP` `packet-up` с STMS-чанкингом `<= 12 KiB`, опциональным асимметричным `download_url`, XMUX-пулом и ротацией соединений, `ProxyDnsTransport::XhttpRelay`) и `NodeKind::XdriveRelay(XdriveRelayConfig)` (безадресный ring-buffer `PUT`/`GET`/опциональный `DELETE` по HTTPS-шаблонам `{slot}`/`{dir}`/`{seq}` с компактным фреймом `BXD1` и защитой от повторов). Оба релея проходят через общие хелперы `wss_relay` (Layer 1 clean-edge override + Cloudflare AS13335, Layer 2 outer desync cascade, строгая фильтрация приватных IP и `TlsCert`/`Auth` ошибок).
  - В Android добавлены сериализуемые DTO `NodeKind.XhttpRelay` / `NodeKind.XdriveRelay`, поддержка секретов, диагностики, импорта/изоляции ссылок и отображения в `ConnectionsScreen`. (Редактирование полей новых релеев в форме `ConnectionsScreen` пока оставлено за JSON/импортом.)
- **Синтетическая DPI-лаборатория `bootfi-bench::dpi_lab` и `tests/dpi_lab_suite.rs`:**
  - Добавлены профили `SignatureDpi`, `BehavioralDpi` (stall при POST `> 16 KiB` + проверка `HandshakePacer`) и `ThreeLockGauntlet` (комбинация L1 blocked direct + L2 outer TSPU + L3 origin geo-block `403 unsupported_country_region_territory`) с метриками `TransportScorecard` (`wire_overhead_ratio`, `goodput_bps`, `ttfb_ms`, `all_layers_unlocked`) и loopback E2E-тестом `XDRIVE`.

### Изменено
- **Снят жёсткий лимит размера Release APK** в `scripts/audit-apk.py` и `DEPLOY.md` (все проверки ABI, 16 KB ELF/ZIP-выравнивания, удаления `.debug_*`, отсутствия дублей/секретов и подписи APK сохранены).

## [1.1.1] - 2026-12-18

### Добавлено
- **Обход мобильных IP-блокировок без стороннего VPN и прокси (`cloudflare_edge.rs`, `google_gfe.rs`, `whatsapp_vip.rs`, `telegram_ws.rs`, `diagnostics.rs`, `session.rs`, `bootfi-jni`):**
  - Добавлен модуль `cloudflare_edge` (`CLOUDFLARE_EDGE_POOL` из 32 чистых Anycast IPv4/IPv6 префиксов, `CloudflareEdgeFallbackCache`) и поддержка официальных альтернативных HTTP/HTTPS портов Cloudflare (`80`, `8080`, `8880`, `2052`, `2082`, `2086`, `2095` для `cf_ws{port}` и `443`, `8443`, `2053`, `2083`, `2087`, `2096` для Telegram и Cloudflare-fronted Discord).
  - Усилен DoH-резолвинг в диагностике, GFE/WhatsApp VIP и JNI: добавлены вторичные независимые ASN (`194.242.2.2`, `208.67.222.222`, `149.112.112.112`, `94.140.15.15`) и автоматический TLS-desync fallback (`resolve_dns_doh_desync`), а для GFE (`STATIC_GFE_FALLBACK_IPS`) и WhatsApp MMX (`STATIC_WA_MMX_FALLBACK_IPS`) добавлены статические резервные пулы с сохранением IPv6 и fallback чата (`is_whatsapp_chat_host`) на порт `5222`.
  - В `NodeKind::Direct` (`bootfi-jni`) проверка разделена на гонку зарубежных ASN (`9.9.9.9`, `8.8.8.8`, `1.1.1.1`, `194.242.2.2`) и контрольный отечественный IP (`77.88.55.242:443`) с кодом `carrier_foreign_ip_restricted` при мобильной фильтрации по «белым спискам».
  - На главном экране (`HomeScreen.kt`) добавлены честный индикатор `IP-блок` при блокировке всех сервисов и 1-тап кнопка `Включить CF Proxy (WS/80)` (`enableCfProxyAndRetune`) без изменения значения согласия по умолчанию.

### Изменено
- Лимит размера универсального Release APK для трёх ABI обновлён с 15,25 до 15,5 МиБ (`16 252 928` байт). Все проверки подписи, 16 КБ выравнивания, очистки отладочных символов и состава APK сохранены.

### Исправлено
- **Повторный автоподбор без задержки при частичной разблокировке (`AutoTuneHealth.kt`, `AutoTuneScheduler.kt`, `AutoTunePlanner.kt`, `BootfiVpnService.kt`, `MainViewModel.kt`):**
  - Введён прогрессивный cooldown частичного доступа `10 → 20 → 30 минут` (в том числе после ручных прогонов и для периодического монитора), сохраняемый в `NetworkPartialCooldownRegistry` через перезапуски VPN и смены `networkGeneration`.
  - Категории с подтверждённой внешней блокировкой (`setKnownBlocked`) больше не накапливают runtime-штрафы `schedulerFailures`, не провоцируя бесконечные циклы автоподбора, при этом внезапная деградация ранее здорового сервиса по-прежнему инициирует переподбор.

## [1.1.0] - 2026-12-18

### Добавлено
- Автоподбор сравнивает результаты TLS и прикладной проверки на разных адресах, учитывает DNS HTTPS и поддерживает шесть вариантов раннего разделения ClientHello.
- В полной диагностике доступны раздельные результаты QUIC v1 и v2 с проверкой сертификата и пробой HTTP/3. Для HTTPS-прокси добавлен отдельный выключенный по умолчанию CONNECT-UDP.
- Для известных хостов сервисов применяются индивидуальные результаты. Статистика чата, медиа и голоса разделена. Telegram различает маршруты к DC для файлов и сообщений.

### Изменено
- Лимит размера универсального APK для трёх ABI увеличен с 15 до 15,25 МиБ. Проверки подписи, выравнивания и состава APK сохранены.

### Исправлено
- Входящий ClientHello из нескольких записей теперь сохраняет SNI. При отборе нескольких адресов IPv6 остаётся среди первых кандидатов.
- Discord Gateway требует WebSocket Upgrade и Hello. Произвольный ответ UDP и отсутствие ответа одной цели больше не определяют доступность QUIC для всей сети.
- Локальный повтор TLS ограничен отдельным полным ClientHello. Данные приложения и 0-RTT не повторяются при переборе вариантов.

## [1.0.9] - 2026-12-17

### Изменено
- Фоновый автоподбор проверяет действующие настройки сервисов и отдельных хостов. При полном поиске он сначала пробует известный для цели вариант. Повторные ответы одной цели больше не увеличивают её вес в рейтинге.
- При потере интернета или сбое диагностики BootFI сохраняет рабочие настройки и делает до трёх повторов за 30 минут с увеличением интервала. Отмена и разовая ручная проверка не запускают повторы.

### Исправлено
- Повторный опрос одних и тех же счётчиков больше не вызывает новый поиск. Сбой одного сервиса и успешные соединения другого учитываются отдельно. После восстановления отменяется ненужный отложенный поиск.
- При смене сети или профиля предыдущая проверка и её таймер не мешают новому подбору. Включение автономного режима учитывает согласие на фоновые проверки.

## [1.0.8] - 2026-12-17

### Исправлено
- **Ложное `WhatsApp ✗ dpi_tls · dpi` в AutoTune (`www.whatsapp.com`):** в `probe_tls_http_l7` (`diag_l7.rs`) и `probe_tls_body_20kb` (`diagnostics.rs`) добавлены стандартные браузерные заголовки Fetch Metadata (`Accept-Language`, `Sec-Fetch-Dest: document`, `Sec-Fetch-Mode: navigate`, `Sec-Fetch-Site: none`) через общий `build_l7_http_get_request`, благодаря чему `www.whatsapp.com/` отвечает `HTTP/1.1 200 OK` (>20 КБ) вместо `HTTP/1.1 400 Bad Request`.
- **Ложное `WhatsApp Media ✗` и нестабильные пробы WhatsApp по ротации IP (`mmg.whatsapp.net` / `mmx-ds.cdn.whatsapp.net`):**
  - Добавлен модуль `whatsapp_vip.rs` (`WhatsappVipFallbackCache`, `discover_reachable_whatsapp_vip_ip`, `prioritize_distinct_prefix_ips`), подключённый в `diagnostics.rs`, `bootfi-jni` (`probe_compat_service`) и `bootfi-engine` (`session.rs`) для автоматического переключения кластера `mmx-ds.cdn.whatsapp.net` с заблокированных `/16` подсетей Meta (`31.13.*`, `157.240.*`) на достижимые edge-IP (без подмены `e*.whatsapp.net`, `chat.cdn.whatsapp.net` и региональных media-хостов).
  - В `diagnostics.rs` и `bootfi-jni` `DoH`-резолверы опрашиваются конкурентно (`1.1.1.1`, `8.8.8.8`, `94.140.14.140` до `9.9.9.9`), собирают несколько разных `/16`-префиксов с параллельной гонкой TCP:443 и ретраем на альтернативном `/16` после неудачи на первом IP.
  - В `bootfi-jni` и `DomainProfileDefaults.kt` (`Base Pack` + миграция в `seedDefaultsIfEmpty`) согласован список допустимых ответов `mmg.whatsapp.net` (`200, 301, 302, 400, 401, 403, 404, 405, 410`).

## [1.0.7] - 2026-12-16

### Добавлено
- **End-to-end проверка Telegram MTProto:** в `bootfi-transport` (`telegram_ws.rs`) реализован чистый obfuscated2 MTProto-зонд (`req_pq_multi#be7e8ef1` -> `resPQ#05162463`) поверх TCP и WebSocket (`verify_mtproto_over_tcp`, `verify_mtproto_over_ws`, `probe_telegram_ws_e2e_over_stream`), проверяющий реальную доставку ответов дата-центра вместо handshake-заглушки.
- **Per-service статистика раннего отвала и деградации:** в `bootfi-model` (`ServiceRuntimeHealth`, `DiagnosticSnapshot.service_health`, `AvailabilityDiagRequest.penalized_strategies`) и `bootfi-engine` (`classify_flow_service`, `TelemetryMsg::ServiceHealthUpdate`) добавлен раздельный учёт живых сбоев по сервисам (`youtube`, `telegram`, `discord`, `whatsapp`) с очисткой при смене сети или стратегии.
- **Явный оффлайн-транспорт сети:** в `bootfi-model` добавлен `NetworkTransportKind::None` (для устранения ложных fallback-определений `"cellular"`/`"wifi"` при отсутствии активной физической сети с маршрутизируемым IP).
- **Углублённые зонды WhatsApp Media и DPI 16KB-отсечки:** в `DomainProfileDefaults`, `DefaultPresets` и `bootfi-jni` добавлены зонды для медиа/API WhatsApp (`mmg.whatsapp.net`, 20 КБ тело `www.whatsapp.com`), включён `blockQuic443 = true` для мессенджеров и реализована детекция mid-stream 16 КБ / 0-байтных обрывов в `pump_tcp_stream_inner` и `pump_telegram_ws_stream`.
- **UI-индикация деградации сервиса:** в `AutoTuneServiceBadge` добавлено поле `runtimeDegraded` и предупреждающее отображение чипа (`сбой · подбор` / `failing · retrying`) на главном экране при активном runtime-сбое конкретного сервиса.

### Исправлено
- **Оптимизация размера релизного APK под бюджет 15 МиБ:** в `.cargo/config.toml` для Android-целей добавлены `--gc-sections`, `--icf=safe` и `--pack-dyn-relocs=android` (с сохранением 16 КБ выравнивания и раскрутки стека), а в `android/app/build.gradle.kts` — ограничение локалей `resourceConfigurations` (`en`, `ru`) и исключение метаданных отладки из ресурсов APK.
- **Выбор физической сети и базовой связности (Stage 1 / DoH):** `PhysicalNetworkSelector` и `MainViewModel.detectPhysicalNetworkNow` теперь фильтруют VPN-интерфейсы, `suspended` и link'и без маршрутизируемого IP (возвращая `"none"` в оффлайне); Stage 1 и DoH-диагностика проверяют несколько регионов и отклоняют ответы с приватными IP или captive-portal редиректом вместо принятия любого HTTP/TLS ответа.
- **Ложные зелёные статусы Telegram и WhatsApp:** удалена некорректная TCP SYN-ACK проверка `e1.whatsapp.net` в JNI, прохождение Telegram WS и direct MTProto/CF-proxy проверяется E2E ответом `resPQ`, а падение `mmg.whatsapp.net` или `www.whatsapp.com` (20 КБ) больше не маскируется за `web.whatsapp.com/favicon.ico`.
- **Консистентность consent на Cloudflare-релей:** `AutoTunePlanner.resolveEffectiveProbeCompat` и `MainViewModel.runProbeBlocking` строго применяют маску согласия на внешний CF-релей, а переключение тумблера сбрасывает кэш TG WS и пересинхронизирует AutoTune.
- **Изоляция деградации и штраф нерабочих стратегий:** 1 успешное соединение больше не обнуляет сбои других сервисов; при деградации `BootfiVpnService` заносит отказавшую стратегию (в т.ч. `raw_oob`) в `penalized_strategies`, пропускает `VERIFY_ONLY` и повторный выбор нерабочего режима при `FULL`-поиске, а OOB-стратегии получают +120 мс штраф при равных задержках.

## [1.0.5] - 2026-12-15

### Изменено и исправлено
- **Исправление YouTube App на Wi-Fi (Google GFE IP failover):**
  - В `bootfi-transport` (`google_gfe.rs`), `bootfi-engine` (`BootfiSession`, `connect_tcp_with_fallbacks`), `diagnostics.rs` и `bootfi-jni` (`probe_compat_service`) добавлен кэшируемый по поколению сети (`GoogleGfeFallbackCache`) обход blackhole-подсетей Google VIP (`172.217.112.4`–`172.217.119.4` `/20`, `/48` IPv6) для `*.googleapis.com`, `*.youtube.com`, `youtu.be`, `*.ytimg.com`, `*.ggpht.com` (строго исключая медиакластеры `*.googlevideo.com`) через достижимые Google Front End IP (`googleapis.com` / `www.youtube.com`, без подмены сертификата и без обхода внешних узлов/WireGuard).
  - В `DomainProfileDefaults` (`Base Pack` и миграция существующих профилей) добавлены домены `youtubeembeddedplayer.googleapis.com` и `play.googleapis.com`, а зонд `gateway.discord.gg` допускает штатный HTTP `404`.
- **Исправление ложных ошибок автоподбора (`Ошибка запуска нативной диагностики` / ложный `Офлайн`):**
  - Исправлен JSON-паритет Rust ↔ Kotlin (`bootfi-model`): добавлены явные `#[serde(rename = "path_dpi_16k_throttle")]` на `BlockRootCause::PathDpi16kThrottle` и `#[serde(rename = "dpi_throttle_16k")]` на `ServiceCheckStatus::DpiThrottle16k`, устраняя скрытый сбой декодирования `AvailabilityDiagReportDto` при сработке 16 KB-зонда (`check_body_20kb`).
  - `build_summary_with_smart_dns` гарантирует `base_internet_ok = true`, если хотя бы одна цель прошла проверку (`direct_ok_count > 0 || bypass_ok_count > 0`), а `BootfiVpnService` / `MainViewModel` отделяют ошибки декодирования/нативного вызова от реального состояния `OFFLINE` и логируют точную причину вместо общей заглушки.
  - В `AutoTunePlanner` распознавание Telegram WS-целей расширено на профильные ID (`pack_base_telegram_2` / `kws*.web.telegram.org` / `WS 101`), чтобы сбой прямого DC IP не затирал рабочий WS-шлюз на чипе Telegram.
- **Автоматические release notes в CI:**
  - В релизный конвейер (`.github/workflows/release.yml`, `scripts/extract-release-notes.py`) добавлено автоматическое извлечение описания релиза из `CHANGELOG.md` для публикации в GitHub Releases.

## [1.0.4] - 2026-12-15

### Изменено и исправлено
- **Автоподбор стратегий и мониторинг сети:**
  - `NetworkMonitor` (`PhysicalNetworkSelector`) детерминированно выбирает лучшую физическую сеть (предпочитая валидированный Wi-Fi над невалидированным/без интернета и сотовыми сетями) и игнорирует обновления собственных возможностей/LinkProperties VPN-интерфейса BootFI.
  - `BootfiVpnService.scheduleAutonomousTune` больше не зацикливает `PROBING` при отмене, `DEVICE_OFFLINE`, устаревшем контексте или `STILL_HEALTHY` (`try ... finally` сброс статуса, кулдаун 5 минут после здоровой `VERIFY_ONLY`-перепроверки и учёт `nextRetryAllowedMonoMs` в runtime-деградации).
  - Сравнение оверлеев в планировщике игнорирует `appliedAtMs`, предотвращая ложные переприменения политики, а `HomeScreen` корректно отображает финальные стадии `done` и `cancelled`.
- **Совместимость YouTube App на Wi-Fi и LocalCompat:**
  - Выделенные узлы (`compat_video`, `compat_discord`) сохраняют стратегию `AUTO` при подтверждённом прямом доступе (`DIRECT`) и больше не заражаются оверрайд-стратегией других сервисов (например, `raw_oob` от WhatsApp) ни в `AutoTunePlanner`, ни в `EffectiveConfigurationResolver`.
  - В `LocalCompat` для TCP TLS ClientHello добавлен ограниченный fallback с обнаружением TLS fatal alert / тайм-аута первого байта (1400 мс) как для `Auto` (при `start_idx >= 2`), так и для явных не-`Auto` стратегий с кэшированием по `(network_generation, sni_or_ip)` в `DesyncStrategyCache`.
  - Блокировка QUIC (`block_quic_443`) расширена на пакеты с Short Header и возвращает гостевому стеку ICMP/ICMPv6 Port Unreachable для мгновенного переключения клиентов на TCP/TLS.
  - В диагностику (`diagnostics.rs`, `probe_node_async`), профиль `Base Pack` (`DomainProfileDefaults`) и классификацию доменов добавлены цели `youtubei.googleapis.com` и `jnn-pa.googleapis.com`; `diagnostics` учитывает потребность соседних хостов категории в desync и не пропускает дочерние цели во второй волне после `OkDirect` на веб-домене.
  - Ручная проверка узла в `MainViewModel` теперь использует актуальный применяемый runtime-профиль из `BootfiVpnService.currentAppliedProfile()` и показывает предупреждение, если узел успешен с замечанием (`parsed.error`).
- **YouTube App API (`youtubei.googleapis.com`), автоподбор и надёжность (28-bug sweep):**
  - **Диагностика, runtime-failover и UI для YouTube App API:** в `QUICK_TARGETS` добавлен `youtube_app_api`, в `diagnostics.rs` добавлен перебор до 3 DoH-IP на сбое TCP и снят преждевременный пропуск Wave 2 для не-Telegram целей (`passing_categories`); `build_summary_with_smart_dns` больше не маскирует сбойные не-Telegram цели за `OkDirect` и продвигает per-host Wave 2 режимы (например `youtubei.googleapis.com -> split1_oob_sni`); `session.rs` ведёт `DesyncStrategyCache` по точному SNI-хосту и расширяет `AUTO_CHAIN` до 9 попыток с обязательным прямым TLS-fallback; `probe_node_async` (`bootfi-jni`) тестирует чистый прямой TLS и обе волны Wave 1 + Wave 2 параллельно; `AutoTunePlanner` корректно отражает частичный сбой и выигрышный desync для `youtubei.googleapis.com`, а `HomeScreen` показывает `Автоподбор в ожидании` вместо «Ожидание запуска туннеля» при запущенном VPN.
  - **Безопасность, сеть и DNS-каскад в Rust (`BUG-001`..`BUG-017`):** `bootfi-model`/`dns.rs` защищены от overflow в `decode_http_chunked_body`, `0.0.0.0/8`, `::`, IPv4-mapped `::ffff:0:0/96` и NAT64 `64:ff9b::/96` rebinding-адресов; `ip_parse.rs` ограничивает размер UDP-полезной нагрузки; `session.rs` сохраняет WG DNS NAT-записи до TTL (2 с) и унифицирует прокси-DNS через `ProxyDnsTransport` для SOCKS5/HTTP/HTTPS/WSS с честной телеметрией и соблюдением `Strict`/`Balanced`/`TlsCert`/эпохи; `UnixFdTun` переведён на неблокирующий `try_send` и гарантированную очистку FD при сбоях создания потоков; `smoltcp` повторяет доставку FIN при заполнении `to_upstream` и точно учитывает лимиты памяти потоков (`32 МиБ`); TCP/53 перехватывается для всех локальных/туннельных узлов кроме WG; `wss_relay` фильтрует приватные IP из системного DNS и проверяет `Sec-WebSocket-Accept`; буферы SOCKS5 UDP и UDP NAT расширены до `65 535` байт; WireGuard проверяет аутентификацию при смене адреса пира и отбрасывает мусорные пакеты без разрыва сессии; `memfd`/`sendfile` прерывает соединение без смешивания байтов после частичной отправки fake-данных; `RouteEngine.update_policy` сохраняет историю сбоев/эскалации узлов.
  - **Стабильность Android-слоя (`BUG-018`..`BUG-028`):** `GitHubUpdater` предпочитает `*-release.apk`; `OwnedTunFd` использует атомарные ссылки, а `BootfiVpnService.onDestroy` сериализует `Stop` с ограниченным 2-с ожиданием actor-корутины и атомарным закрытием сессии; импорт прокси-URI с паролем больше не включает `allowInsecurePlaintextAuth` без диалога подтверждения (`ConfigParsers`, `MainViewModel`, `MainActivity`); `EffectiveConfigurationResolver` и `AutoTunePlanner` сохраняют пользовательский `sniStrategyMap` при пустом оверлее и флаг `telegramWsBridge`; добавлен единый singleton-провайдер `BootfiSharedStores` с `@Synchronized` `NetworkKnowledgeStore` (синхронизация кэша после обрезки `MAX_BYTES`) и монотонными ID в `QualityHistoryStore`; `PresetMigrationEngine` выполняет 3-стороннее слияние `smartDnsCatalog`; `BootfiVpnService` целиком делегирует планирование проб в `AutoTuneScheduler`; `Ipv4LinkDetector` и `Ipv6LinkDetector` отфильтровывают `169.254.0.0/16` и ULA `fc00::/7` под синхронизацией `NetworkMonitor`.

## [1.0.2] - 2026-12-14

### Изменено и исправлено

- **Профили «из коробки» и гейтинг по внешнему узлу:** по умолчанию включён только **Base Pack** (YouTube, Telegram, Discord, WhatsApp); включение **Соцсетей**, **ИИ-сервисов** и пользовательских профилей требует хотя бы одного активного внешнего узла (VPN, прокси или WSS Relay) в разделе **Узлы**.
- **Отказ от DNS-обхода блокировок:** убраны Smart DNS турнир, каталог 18 bypass-резолверов и `SmartDns` DNS-маршрутизация; шифрованный DNS (DoH/DoT) используется только для оптимизации и защиты резолвинга.
- **Автономная перепроверка стратегий раз в 6 часов и различение сбоев (`VerifyOnly` / `ServiceOutage`):** перед поиском новых стратегий диагностика проверяет интернет устройства (`base_internet_ok`), классифицирует серверные ошибки `HTTP 5xx` как `ServiceOutage` (`ServiceUnavailable`, не сбрасывая рабочие стратегии) и прогоняет активную стратегию (`VerifyOnly`) раз в 6 часов или при деградации.
- **Telegram WS/CF диагностика и FFI-сериализация:** исправлено расхождение serde имени `TcpDesyncMode::RawMultiSplit` (`raw_multisplit`, вызывавшее сбой запуска нативной диагностики), добавлена обязательная инъекция WS-шлюза `kws2.web.telegram.org` в `Base Pack`, а незавершённые цели получают явный финальный статус без зависания бейджа в `probing`.
- **Точное обнаружение стороннего VPN (`OtherVpnDetector`):** фильтр активной сети (`activeNetwork` + `NET_CAPABILITY_INTERNET` + `VpnService.prepare != null`) устраняет ложный баннер «Активен другой VPN» при VoWiFi/IMS IPsec на Android.
- **Проверка всех узлов и исправления UI/UX:** кнопка «Проверить все» вверху **Узлов** проверяет и отображает статус даже отключённых узлов; в **Профилях** убраны кнопки калибровки и Smart DNS, исправлена вёрстка редактора профиля и реальные индикаторы правил; на **Главной** исправлено обрезание правого статуса и унифицировано название «Автоподбор стратегий»; шаг 3 **Онбординга** переведён на интерактивный автоподбор с кнопкой «Остановить» и живыми бейджами.
- **Кэширование APK-обновлений и умные уведомления о релизе (`GitHubUpdater`, `CachedApkStore`, `UpdateAvailableDialog`):** добавлены `If-None-Match` (ETag/`304`) и фильтр пререлизов при проверке GitHub Releases, кэширование и SHA-256 верификация APK на диске с автопродолжением установки после выдачи разрешения `Unknown app sources` (без сброса и повторной загрузки файла), а также однократное модальное окно при первом обнаружении релиза с компактной иконкой обновления возле заголовка в `TopAppBar` при повторном входе или сворачивании.
- **L7-зонд WhatsApp (`DomainProfileDefaults`):** проверка `web.whatsapp.com` переведена на `/favicon.ico` с допуском `HTTP 400`, устраняя ложный статус `dpi_tls` после успешного TLS DPI-обхода (голый `GET /` сервер `web.whatsapp.com` отдаёт с `400 Bad Request`), включая автоматическую миграцию ранее сохранённого `Base Pack`.

## [1.0.1] - 2026-12-14

### Добавлено и улучшено

- **Слоёные доменные профили «из коробки», Smart DNS, диагностика первопричин и `WSS Relay` (`bootfi-model`, `bootfi-policy`, `bootfi-transport`, `bootfi-engine`, `bootfi-jni`, Android UI):**
  - Добавлены 3 встроенных доменных профиля (все 3 включены по умолчанию: **Base Pack**, **Соцсети**, **ИИ-сервисы**), поддержка пользовательских профилей, изменение приоритета `▲`/`▼` (выше = приоритетнее) и настраиваемый приоритет конфликтов `RulePrecedenceMode` (`AppRulesFirst` по умолчанию, переключаемо на `DomainProfilesFirst`).
  - Добавлен каталог **Smart DNS** (`18` встроенных DoH/DoT-резолверов + пользовательские адреса), маршрутизация по SNI/Host + `DomainIpCache` в `bootfi-engine` и поддержка per-app ручного `AppRule.dns_override` (`AppsScreen` переведён в строго ручной режим без участия в автоподборе).
  - Реализованы классификация первопричин недоступности (`DNS_POISONED`, `PATH_DPI_TLS`, `PATH_DPI_16K_THROTTLE`, `PATH_IP_BLOCKED`, `SERVICE_GEO_BLOCKED`, `SERVICE_WAF_CHALLENGE`, `BOTH_PATH_AND_SERVICE`), двухфазный турнир подбора (`Direct + DPI` → `Smart DNS / Proxy / WSS Relay`), узел **`NodeKind::WssRelay`** для serverless-релеев на Cloudflare Workers и Google Cloud Run (`docs/serverless-relay.md`) и JNI `nativeRunDiagnosticsWithSecrets`.
  - Обновлена навигация (`Главная`, `Профили`, `Узлы`, `Защита` + `Система`), добавлен экран `ProfilesScreen` (редактор профилей и правил, выбор Smart DNS, проверка домена, калибровка сетей) и обновлён 3-шаговый онбординг с опциональной живой калибровкой **Домашний Wi-Fi → Мобильная сеть**.

- **Неразрушающие оверлеи AutoTune, разделение памяти сетей и планировщик по монотонным часам (`EffectiveConfigurationResolver`, `NetworkKnowledgeStore`, `NetworkIdentityClassifier`, `AutoTuneScheduler`):**
  - Фоновый автоподбор и восстановление знаний о сети больше не перезаписывают `UserProfile`: сервис применяет временный `AutoTuneRuntimeOverlay` через `EffectiveConfigurationResolver` (с маской `PrivacyConsentState` и диффом полей `EffectiveFieldDiff`), а на главном экране доступны явные действия «Вернуть мой» и «Сохранить в профиль».
  - Память сетей перенесена в отдельное ограниченное хранилище `NetworkKnowledgeStore` (`network_knowledge_v2`, до 16 записей / `<= 64 KiB`, 7-дневный TTL без продления на чтении, отбраковка будущих меток времени в `UNVERIFIED`, мгновенное удаление с диска при отзыве) с устойчивым `NetworkIdentityClassifier` (нормализованный список DNS, распознавание переподключения и непрерывного дескриптора).
  - Оркестрация `BootfiVpnService` вынесена в чистый детерминированный автомат `AutoTuneScheduler`: объединение частых сигналов, контекстное ограждение для отбрасывания устаревших результатов, монотонный срок повтора (`max(finished+60s, started+90s)`), перебивание свежего кэша при устойчивой деградации (`>= 6` сбоев), 10-минутное подавление повторных запусков после частичного подбора и однократный ручной зонд без эскалации.
- **Честная телеметрия трафика и очередей, адаптивный опрос UI и энергоэффективность (`DiagnosticSnapshot`, `BootfiSession`, `BootfiVpnService`):**
  - В Rust (`bootfi-model` / `bootfi-engine`) и Android (`DiagnosticSnapshotDto`) добавлен раздельный учёт байтов и потоков (`direct_*` / `tunnel_*`, `cancelled_flows`, `dns_failed_flows`) и раздельные счётчики переполнения/закрытия очередей (`queue_drop_full`, `queue_drop_closed`), обновляемые строго при `try_send`; таймеры `smoltcp` и WireGuard переведены на `MissedTickBehavior::Delay`.
  - В `BootfiVpnService` добавлен адаптивный интервал опроса телеметрии (`2.5 с` при открытом экране `MainActivity` по жизненному циклу `ON_START`/`ON_STOP`, `15 с` в фоне).
- **Локальная история качества, детали сервисов, разбивка трафика и улучшения UI (`QualityHistoryStore`, `TrafficShareCalculator`, `ServiceDetailSheet`, `HomeScreen`, `AppearanceSheet`, `SystemScreen`):**
  - Реализовано ограниченное хранилище локальной истории (`QualityHistoryStore`: `<= 200` записей / `<= 64 KiB`, только RAM при `SESSION_ONLY`, мгновенная обрезка при уменьшении срока хранения и независимая очистка) и калькулятор распределения трафика (`TrafficShareCalculator`).
  - На `HomeScreen` убрана некорректная привязка заголовка к первому узлу (показывается активная область перехвата), добавлены карточка «Как идёт трафик», строка маршрутизации DNS, баннер временного авто-переопределения, `ServiceDetailSheet` (без сетевых обращений при открытии) и TalkBack-подписи; в `SystemScreen` добавлены таймлайн «Локальная история качества» с фильтрами и честная сводка границ гарантий BootFI; в `AppearanceSheet` добавлены валидация Hex, живое превью контраста токенов и явное применение/сброс.
  - Добавлены модульные и поведенческие тесты для Rust (`t14_t15_queue_drop_accounting_and_path_share_metrics`) и Android (`AutoTuneAndNetworkLayerTests`, `MetricsHistoryAndUiProjectionTests`).

- **Надёжность хранения, миграции и управления секретами (`ProfileContainerV2`, `ProfileSchemaCodec`, `PresetMigrationEngine`, `ProfileCommandExecutor`, `SecretStore`, `RecoveryScreen`):**
  - Внедрены версионированный внутренний контейнер `ProfileContainerV2` с проверкой SHA-256 и атомарным staging-сохранением с read-back верификацией, строгий парсер `ProfileSchemaCodec` (`ignoreUnknownKeys = false` и отказ при неподдерживаемой `schema_version` в Android и Rust `bootfi-model`), а также bounded SAF I/O (`BoundedDocumentIo`: ограничение размера, глубины JSON `<= 16`, строгий UTF-8 и кооперативная отмена).
  - Добавлены 3-стороннее обновление встроенных пресетов без перезаписи пользовательских правил/DNS/узлов (`PresetUpgradeProposal`) и сериализованный `ProfileCommandExecutor` с проверкой ревизии, журналом операций, ротацией неизменяемых `secretRef`, изоляцией импортированных секретных ссылок и TTL-ограниченным `Undo` без хранения сырых ключей.
  - Повреждённые контейнеры, неподдерживаемая версия схемы или заблокированный `AndroidKeyStore` переводят интерфейс на `RecoveryScreen` без автоудаления данных и без запуска VPN на заводской конфигурации по умолчанию; `SecretStore` проверяет запись повторной расшифровкой и не удаляет ключи при сбое чтения или неполном листинге.
- **Детерминированное применение политики, жизненный цикл TUN и единая проекция статусов (`ProfileApplyTracker`, `BootfiVpnService`, `OwnedTunFd`, `PolicyStrictnessGuard`, `BootfiSurfaceProjection`):**
  - Внедрён `ProfileApplyTracker` с раздельными ревизиями (`desired` / `applied` / `confirmed`) и 60-секундным окном подтверждения по монотонным часам и признакам живого трафика/узлов перед записью `LastKnownGood`; `PolicyStrictnessGuard` запрашивает явное подтверждение при откате, ослабляющем ограничения безопасности.
  - Команды `BootfiVpnService` сериализованы через `Channel<VpnCommand>` с конечным автоматом `VpnLifecycleStateMachine` (включая `AWAITING_PERMISSION`, `RECONFIGURING`, `STOPPING` и различие `USER_STOP` / `REVOKED_BY_SYSTEM`), однократным владельцем дескрипторов `OwnedTunFd` и каноническим `TunSignatureHash` по отсортированным пакетам.
  - Единая проекция `BootfiSurfaceProjection` синхронизирует статус между главным экраном, приватным/обезличенным публичным уведомлением Android и Quick Settings Tile.
- **Безопасный экспорт диагностики и обновление списков CF Proxy без побочных эффектов (`DiagnosticReportBuilder`, `CfProxyDomainUpdater`):**
  - Удалена подмена диагностического отчёта экспортом полного профиля; добавлен pipeline сборки обезличенных диагностических отчётов по белому списку (`MINIMAL` / `STANDARD` / `EXTENDED`, `<= 64 KiB`) с защитой от гонок (`DiagnosticExportCoordinator`) и разделением UI-действий.
  - Обновление списка доменов CF Proxy теперь загружает черновик `CfProxyRefreshDraft` с diff-предпросмотром (`+N / -M`) без автоматического включения моста, создания узлов или запуска `AutoTune`.
- **Единый приоритет политики, честный предпросмотр маршрутов и защита LAN (`bootfi-policy`, `nativePreviewRoute`, `AppsScreen`):**
  - В `evaluate_policy()` зафиксирован порядок приоритетов: запрет IPv6, явные `Blocked`/`UnknownOwnerFailClosed` и несовместимый с `MandatoryTunnel`/`allow_direct=false` выход проверяются **до** исключения частных подсетей LAN; в `BootfiVpnService` глобальный LAN `excludeRoute` подавляется при `requiresInTunLanEnforcement()`.
  - Добавлен общий read-only движок предпросмотра (`select_route_readonly`, `PreviewRouteRequest`/`Response`, `nativePreviewRoute`), убраны ложные fallback-вердикты `ALLOW` при недоступном JNI и доработан `AppsScreen` (статистика охвата, фильтры `Вне VPN`/`Свои правила`, индикация конфликтов и кнопка «Что произойдёт?»).
- **Управляемый DNS failover, ограниченный DNS-кэш и статус резолвера (`DnsFallbackMode`, `IsolatedDnsCache`, `DnsRuntimeStatus`, `ProtectionScreen`):**
  - Разделены режимы резервного DNS (`Strict`, `Balanced` по умолчанию с шифрованными backup DoH и без открытого UDP, `MaxAvailability` с явным opt-in для UDP), добавлено немедленное прерывание при `TlsCert`, ограниченный `IsolatedDnsCache` (2048 записей / 2 МиБ, пропуск `TTL=0`), изоляция кэша по `dns_fingerprint` и эпохе `live_context_epoch` и вывод `DnsRuntimeStatus` в `ProtectionScreen`.
- **Центр приватности, локальные согласия, черновиковый онбординг и усиленный `GitHubUpdater` (`PrivacyCenterScreen`, `OnboardingScreen`, `OutboundEndpointRegistry`):**
  - Вынесено локальное состояние согласий `PrivacyConsentState` (`privacy_consents_v1`: автообновления включены по умолчанию, фоновые DPI-пробы, внешний CF Proxy, память сетей и история отключены/ограничены сессией до явного согласия), реестр получателей `OutboundEndpointRegistry`, маскирование runtime CF Proxy (`applyConsentMask`) и немедленный отзыв без смены `StrategyControlMode`.
  - Онбординг переведён на локальный черновик с офлайн-завершением («Сохранить и запустить» / «Сохранить без запуска») и диалогом подтверждения разовой проверки (`ActiveProbeConsentDialog`); `GitHubUpdater` усилен проверкой хостов HTTPS GitHub, ограничением редиректов/размеров, отменой и верификацией пакета, версии и подписи APK.

## [0.3.0] - 2026-12-13

### Добавлено и исправлено

  - **Автоматический Cloudflare Proxy пул (`cf_proxy_ws`) для Telegram на мобильных сетях без ручной настройки:**
    - В `telegram_ws.rs`, `diagnostics.rs`, `session.rs` и `bootfi-jni` добавлен встроенный пул Cloudflare Proxy доменов с ротацией edge-IP (`162.159.*`, `104.16.*`, `172.64.*`), оценкой здоровья и прогрессивным cooldown (`429`/`403`/`5xx`/таймауты), а также каскад `Direct WS -> Custom Relay -> CF Proxy Pool`:
      - Быстрый транспорт `WS/80` (без утечки `Origin: web.telegram.org`, с опциональным HTTP `Host:` split) со строгой проверкой RFC 6455 `Sec-WebSocket-Accept` (FIPS-180-4 SHA-1) против подмены 101-ответов.
      - Запасной транспорт `WSS/443` с разделением TLS SNI (`<base-domain>`, строго верифицированный сертификат, classical-first кривые + DPI desync) и HTTP-заголовка `Host: kws{dc}.{domain}` (без `-1`).
    - Устранено многосекундное зависание на недоступных IP прямого шлюза Telegram: параллельная предпроверка TCP-443 (1.3 с) + кэш `WsRouteWinner` / `direct_blocked` на поколение сети, расширена карта DC1–DC5/DC203 (`149.154.175.55`, `149.154.167.35/36`, `91.105.192.0/23`, `91.108.56.198`, `2a0a:f280:203::/48`), а `build_summary` больше не записывает Cloudflare/Relay IP в `recommended_telegram_dc_ips`.
    - В **Система → Автоподбор и сеть** и `CfProxyDomainUpdater` добавлены переключатели пула Cloudflare Proxy / `WS/80`, поле пользовательских доменов (с проверкой в `validate_profile`) и кнопка обновления списка.
  - **Портфель из 22 DPI-стратегий (2 волны), исправление Telegram на домашней сети и усиление мобильного обхода:**
    - Добавлены 6 новых нерутовых стратегий: `Split1DisorderSni`, `Disorder1TlsRecSni`, `HostFakeSplit` (фейковый фрагмент посреди SNI на `TTL=3` + 4 сегмента хвоста для Fast Retransmit), `FakeTtl3TlsRecOob`, `MultiDisorderSni` и `WinClampMssDisorder` (`TCP_WINDOW_CLAMP=1024` + `TCP_MAXSEG=88`); `build_fake_tls_client_hello` переведён на рандомизированный TLS 1.3 decoy (`ya.ru`) + `supported_versions`, а снятие `TCP_WINDOW_CLAMP` отложено до приёма `6 КБ`.
    - Исправлен ложный статус `Telegram ✗ dpi_tls` на домашнем Wi-Fi: `discover_telegram_ws_endpoints` теперь отбирает только проверенные TLS WebSocket-шлюзы (исключая сырой тестовый DC203 `91.105.192.100`), чередует до 3 разных IP по приоритету и пробует прямой WS/ALPN `http/1.1` на всех 3 IP; `telegram_ws.rs` убрал `.220` из DC1/DC3/DC5 и продолжает перебор при `TlsCert`.
    - Для мобильных сетей добавлены DC-согласованный failover по IPv6/alt-портам (`5222`/`80`) и перебор Cloudflare Anycast edge-IP (`162.159.*`, `104.16.*`) для `Telegram WS Relay`, а также подсказка при `ip_block` на главном экране и кнопка копирования `_worker.js` в **Система → Автоподбор и сеть**.
  - **2-волновой портфель (Wave 1 + Wave 2, `bootfi-transport`, `bootfi-model`, `bootfi-engine`):** нерутовый zero-copy `--fake` на `memfd_create` + `sendfile` + `IP_TTL` и in-place подменой на реальный ClientHello для fast-retransmit (`FakeTtlTlsRec`, `FakeTtlOob`), `Split1OobSni` (`-s1 -o1+s`), `OobPos1` (`-o1`), `HybridTlsRecOob`, `HybridMssOob`, `HybridDisorderTlsRec`, `OobMultiSplit`, `Ttl2DisorderMss`, `Ttl3DisorderOob`, `TlsRecVerFuzz`, `SniMicroLadder`, `HybridWinClampOob`.
  - **Без голодания Wave 2, исправление статуса Wi-Fi и без >10-минутных зависаний:** увеличена параллельность (`MAX_PARALLEL_PROBES = 36`), Wave 2 пропускает вторичные цели уже прошедших категорий и отдаёт бюджет заблокированным категориям (Discord и др.); `AutonomousStrategyPlanner.effectiveBlockedCount` считает заблокированные базовые категории (`youtube`, `telegram`, `discord`, `whatsapp`), исключая ложный статус «Частично» на домашней сети при пропущенных вторичных целях; на частичных результатах глобальный режим остаётся `Auto` с сохранением победителей в `sni_strategy_map`; `resolve_target_ip` использует защищённый DoH до системного DNS, работает кооперативная отмена (`nativeCancelDiagnostics`) и дедупликация запусков.
  - **Многошлюзовый Telegram WS, Relay-мост и alt-порты:** `telegram_ws.rs`, `diagnostics.rs` и `session.rs` перебирают `kws*`, `zws*`, `venus`/`vesta`/`web.telegram.org`, расширенный пул IP `149.154.*` / `91.108.*` / IPv6 с таймаутом 2.5 с и нативные MTProto-порты `5222` / `80`; добавлено поле `telegram_ws_relay_url` (`Система → Автоподбор и сеть → Telegram WS Relay`) для персонального Cloudflare Worker с автоматическим прогоном Wave 1/Wave 2 TLS-desync (инструкция в `docs/telegram-cf-worker.md`); `probe_node_async` возвращает реальные `service_checks`.
- **Интерактивный подбор на главной, иерархическая навигация настроек, новые настройки по умолчанию и полная локализация:**
  - На главном экране карточка автоподбора показывает прогресс `0–100%`, текущий этап, таймер, инкрементальные кликабельные бейджи сервисов с подробностями и кнопку «Остановить».
  - Экран `Система` переработан в плоский **Settings Hub** с вложенными разделами и поддержкой двухпанельной раскладки (`>= 680.dp`).
  - Значения по умолчанию обновлены на акцент **Индиго (`#6366F1`)**, тему **«Как на устройстве» (`SYSTEM`)**, автопроверку обновлений **включено** (`autoCheckUpdates = true`) и выбор языка системы (`AppLanguage` / [`values/strings.xml`](android/app/src/main/res/values/strings.xml) + [`values-ru/strings.xml`](android/app/src/main/res/values-ru/strings.xml)) с полным переводом ошибок ([`BootfiErrorTranslator`](android/app/src/main/java/org/bootfi/android/data/BootfiErrorTranslator.kt)).
  - **Лицензия Apache 2.0:** проект переведён исключительно под `Apache-2.0` (`Cargo.toml`, `README.md`, `README.en.md`, `PASSPORT.md`, удалён `LICENSE-MIT`).

- **Исправление мобильного интернета (Telegram + YouTube), автономный подбор стратегий (without human in loop) и манифест-онбординг:**
  - **Telegram на мобильной сети (IPv6 / NAT64 + мобильный DPI):** `is_telegram_dc_ip` и `telegram_ip_to_dc` теперь распознают официальные IPv6-подсети Telegram (`2001:67c:4e8::/48`, `2001:b28:f23c::/46`) и RFC 6052 NAT64 (`64:ff9b::/96`), чтобы IPv6-соединения не обходили `TelegramWsStream`; добавлены сбор фрагментированных MTProto-init фреймов `< 64` байт, многостратегийный TLS desync для `wss://kws*.web.telegram.org` с кэшем победителей `(net_gen, dc_id)` и DoH-фоллбэком шлюзов.
  - **YouTube на мобильной сети (ускорение и анти-троттлинг):** полный проход по всем 8 стратегиям `AUTO_CHAIN` в `Auto` с таймаутом первого ответа `1400 мс`, адаптивный сотовый TUN MTU (`1280` при IPv6/NAT64, `1360` на IPv4 LTE/5G; `1420` на Wi-Fi сохранён), буфер потока `32 KiB` / `64` фрейма и корректное подавление `AAAA` при включённом `prefer_ipv4`; быстрая диагностика проверяет 20 КБ body-троттлинг для YouTube и стратегии `raw_oob`/`raw_disorder`.
  - **Автономный подбор стратегий без участия человека и ручной режим с предупреждением о рисках:** добавлен фоновый однопоточный оркестратор в `BootfiVpnService` (`AutoTunePlanner` + `AutoTuneSnapshot`), который автоматически адаптируется при старте, смене Wi-Fi ↔ мобильная сеть и деградации, а также секция **«Автоподбор стратегий»** на главном экране; переход в `MANUAL`-режим в `Система → Сеть` защищён явным диалогом о прямом влиянии и рисках неосторожного изменения параметров.
  - **Портирование обновлённого UI и манифест-онбординга:** экран `OnboardingScreen` перенесён из утверждённого дизайн-прототипа с манифестом свободного интернета, 4 стартовыми конфигурациями, выбором области перехвата, Kill Switch + Quad9 DoH и включением автоподбора стратегий.

- **Zapret-уровень нерутового обхода и диагностики (`TCP_MAXSEG`, `RawMultiSplit`, SNI hostlist/категории, память сетей и multi-DC):**
  - **Низкоуровневая нарезка TCP (`TCP_MAXSEG` + `RawMultiSplitSni` + `tpws` HTTP split):** добавлен `connect_tcp_protected_with_mss` с установкой `IPPROTO_TCP / TCP_MAXSEG` (88–1460 байт) строго после `protect()` и до `connect()`, режим `MssSplit` (`MSS 88`), 3-кусковая нерутовая нарезка внутри TLS `ClientHello` (`RawMultiSplit` — до, внутри и сразу после SNI без разбиения TLS-записи), а также нарезка HTTP-заголовка `Host:` в стиле `tpws`. Цепочка `AUTO_CHAIN` расширена до 8 стратегий.
  - **SNI-экстрактор, правила по доменам/категориям (`sni_strategy_map`) и кэш по SNI:** `extract_tls_sni_host` и `classify_sni_category` позволяют задавать отдельные стратегии для категорий (`youtube`, `discord`, `telegram`, `whatsapp`) и суффиксов доменов с раздельным кэшированием победителей в `DesyncStrategyCache`.
  - **Умный `blockcheck`-движок и память стратегий по сетям:** полная диагностика проверяет 8 TCP-стратегий и мобильный чат WhatsApp (`e1.whatsapp.net:443`, Noise TCP), возвращает `recommended_category_modes`, а Android (`ProfileRepository.saveLearnedNetworkStrategy`, `BootfiVpnService`) сохраняет подобранную стратегию в привязке к обезличенному ключу `(transport, DNS)` (LRU на 16 сетей) и автоматически восстанавливает её при переключении сетей на локальных профилях.
  - **Multi-DC таблица Telegram WS (`DC1`–`DC5`) и пользовательские `telegram_dc_ips`:** добавлена поддержка приоритетных переопределений IP шлюзов по номеру DC и UI-полей `TCP MSS`, `Telegram DC → IP` и сброса SNI-правил в `Система → Сеть`.

- **Прорыв обхода блокировок на домашней сети (`LocalCompat`, Telegram WS, DoH и Android-рантайм):**
  - **Telegram WebSocket шлюз (`tg-ws-proxy` parity):** `TelegramWsStream` маршрутизирует DC2 и DC4 через подтверждённо доступный шлюз `149.154.167.220:443` с fallback на прямой IP, поддержкой HTTP 302 редиректов `/apiws`, мягким кэшем сбоев (`2 ошибки → 20 с`), cancel-safe full-duplex приёмом (`TelegramWsEvent`) и отдельной нарезкой конвейерного первого abridged-фрейма за 64-байтным init-заголовком.
  - **Расширенные нерутовые TCP-стратегии без искажения TLS-записи (`RawSplitSni` / `RawOobSni` / `RawDisorderSni`):** добавлен режим `TcpDesyncMode::RawSplit` («SNI Split»), порядок `AUTO_CHAIN` обновлён под проверенных победителей (`RawSplitSni` → `MultiSplitSniTlsRec` → `RawOobSni` → `RawDisorderSni` → `DisorderTlsRec` → `DisOobTlsRec`), расширен сбор хвоста Post-Quantum `ClientHello` до 250 мс и добавлен общесетевой кэш победившей стратегии на `network_generation`.
  - **Быстрая параллельная гонка DoH (`Quad9` по умолчанию):** вместо последовательных 20-секундных таймаутов `resolve_dns_over_node` запускает DoH-кандидатов (`configured`, `9.9.9.9`, `1.1.1.1`, `8.8.8.8`) параллельно с таймаутом 1.8 с и кэшированием рабочего DoH на поколение сети; встроенные пресеты переведены на Quad9 DoH с миграцией `v2 → v3` без затрагивания кастомных WG-профилей.
  - **Исправления Android и диагностики:** `NetworkMonitor` (`Ipv6LinkDetector`) больше не принимает link-local `fe80::/64` за глобальный IPv6; убран шторм `requestTileRefresh()` на каждом событии в `BootfiVpnService`; 0-байтовые idle-таймауты UDP NAT больше не засчитываются как успешные ответы `10 ms`; в диагностике добавлена реальная проверка `HTTP 101 Switching Protocols` для Telegram WS (`149.154.167.220`) и матрица из всех 6 стратегий; исправлен перенос подписей навигации, строки профиля и кнопок на экране подключений.

- **Высокоскоростная Zapret-совместимая диагностика доступности и DPI (`Быстрая ~3 с` и `Полная DPI`):**
  - В `bootfi-model`/`bootfi-transport`/`bootfi-jni` реализован асинхронный параллельный движок (`run_availability_diagnostics`, JNI `nativeRunDiagnostics`): проверка базовой сети (`ya.ru`, `vk.com`), параллельный выбор быстрого рабочего DoH (`9.9.9.9`, `1.1.1.1`, `8.8.8.8`, `94.140.14.140`), детектор DNS-подмены/таймаутов, TCP Ping, HTTP/80 DPI-редиректов, TLS-рукопожатий и MITM, 16–20 КБ body-троттлинга и QUIC (`UDP/443`), а также параллельный перебор всех 4 нерутовых TCP-стратегий (`split`, `disorder`, `oob`, `disoob`) с рекомендацией оптимального режима.
  - `DesyncFirstWriteStream` обобщён под выбор конкретной стратегии (`split`, `disorder`, `oob`, `disoob`); зонд `LocalCompat` в `bootfi-jni` ускорен за счёт параллельной гонки `9.9.9.9` и `1.1.1.1` без 3-секундного зависания на заблокированном адресе.
  - В `Система → Журнал` добавлены кнопки запуска быстрой и полной диагностики, сводка с вердиктом и кнопкой применения рекомендованной стратегии в 1 касание, послойный статус по сервисам (YouTube, Telegram, Discord, WhatsApp, GitHub) и копирование JSON-отчёта.

- **Локальные конфигурации по умолчанию (без SOCKS5/HTTP/HTTPS) для YouTube, Telegram, Discord и WhatsApp:**
  - Исправлены 7 критических причин сбоев нерутового локального обхода на Android 13+: `Direct` больше не перехватывает трафик у `LocalCompat` в `RouteEngine` (и `LocalCompat`/`Direct` не уходят в `Cooldown` на транзиентных ошибках); IPv4-адресация TUN перенесена в `198.18.0.1/30` (DNS `198.18.0.2`) без конфликта с `excludeRoute("10.0.0.0/8")` на Android 13+; виртуальный IPv6 добавляется только при наличии IPv6 в физической сети или WG; для режима `AutoDirectAllowed` разрешены запросы `netd` DNS и unconnected UDP-сокеты; добавлено событийное пробуждение `smoltcp` (`Notify`) без 25 мс задержки; внедрён отказоустойчивый локальный DoH (`unfiltered.adguard-dns.com` → Quad9/Google с desync → системный UDP DNS).
  - Движок нерутового desync в `bootfi-transport`/`bootfi-engine` расширен техниками TCP `Disorder` (`IP_TTL=1`), `OOB`/`DisOOB`, многосегментным разрезом по SNI, прозрачным перебором стратегий `Auto`-цепочки до ответа сервера с кэшированием по IP и TTL-ограниченными реалистичными UDP-приманками.
  - Добавлен чистый Rust-мост `TelegramWsStream` (AES-256-CTR + детектор obfuscated2 MTProto + нарезка batched abridged-сообщений → проверенный TLS + WebSocket `wss://kws*.web.telegram.org/apiws` с внешним TLS desync).
  - В Android добавлен `BootfiDefaultPresets` (`AppRuleKind.MANDATORY_NODE`, авто-миграция v1→v2 встроенных пресетов в `ProfileRepository` без затрагивания кастомных WG-профилей), расширены настройки `Desync-режим`, `TTL приманок` и `Telegram WebSocket мост` в `Система → Сеть`.
  - Добавлены модульные, транспортные, E2E (`bootfi-bench`) и JVM-тесты (`BootfiUnitTests`).

- **Обфускация AmneziaWG (AWG 1.0) для WireGuard:**
  - Чистая реализация обфускации поверх `boringtun` в `bootfi-transport` (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`–`H4`): отправка мусорных UDP-дейтаграмм перед рукопожатием, случайный паддинг `S1`/`S2`, подмена заголовков `1–4 ↔ H1–H4` и тихая отбраковка мусорного трафика на приёме без разрыва туннеля.
  - Обратно-совместимая схема `AmneziaWgConfig` и fail-closed валидация в `bootfi-model` и Kotlin (`ConfigParsers` поддерживает импорт `.conf` с полями AWG 1.0 и беззнаковыми `u32` заголовками, а `ConnectionsScreen` добавляет переключатель, все 9 параметров и генератор случайных значений в редактор и детали узла).
  - Добавлены модульные, транспортные (включая проверку байтовой сигнатуры на UDP и отказ при несовпадении), E2E (`bootfi-bench`) и JVM-тесты.

## [0.2.0] - 2026-12-12

### Изменено

- **Android UI («Quiet Pure»):** приложение переведено на минималистичный дизайн из утверждённого прототипа с обновлённым логотипом (`ic_bootfi_logo`, `ic_bootfi_tile`, `ic_launcher_fg`), 4 темами (`Светлая`, `Светлая контрастная AAA`, `Тёмная`, `Тёмная контрастная AAA`), настраиваемым акцентом с автоподбором контрастности WCAG AA/AAA (`BootfiContrastSolver`) и адаптивной навигацией (`NavigationBar` / `NavigationRail`).
- **Уведомления, скелетоны и лоадеры:** добавлен стек уведомлений `BootfiToastHost` с обратимым действием `Отменить` (`Undo`), верхний hairline-индикатор, скелетоны экранов, прогресс последовательной проверки узлов и прогресс загрузки/SHA-256 проверки обновлений (`GitHubUpdater.downloadAndVerifyApk` + `onProgress`), а также `ModalBottomSheet` для правил приложений, деталей/редактора узлов и оформления.
- **Раздел для разработчиков (`Система → Разработка`):** добавлены песочница скелетонов/лоадеров/тостов/задержек, живой предпросмотр системного уведомления и Quick Settings Tile, инспектор `TunSignatureHash` и телеметрии, интерактивный `PolicyDryRunEvaluator` и отладка движения/WCAG (`Slow-Mo 4×`, `Reduced Motion`, границы `>= 44dp`).
- **Тесты (`BootfiUnitTests`):** добавлены JVM-тесты для `BootfiContrastSolver`, сохранения темы/акцента/dev-режима в `ProfileRepository`, `PolicyDryRunEvaluator` и `TunSignatureHash`.

## [0.1.0] - 2026-12-12

### Добавлено

- **Rust-ядро (`core/`):** крейты `bootfi-model`, `bootfi-policy`, `bootfi-transport`, `bootfi-engine`, `bootfi-jni` и `bootfi-bench` под двойной лицензией `MIT OR Apache-2.0`.
- **Политики и маршрутизация:** строгий Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`), fail-closed проверка неизвестных UID, двух-оконный гистерезис, коалесцирование сбоев, активный watchdog blackhole, временный обход Captive Portal с автоматическим истечением срока и логарифмический семплер событий.
- **Транспорты и плоскость данных:** защита исходящих сокетов (`VpnService.protect()`), IP-туннель WireGuard (`boringtun`) с NAT и проверкой `AllowedIPs`, userspace TCP-стек (`smoltcp`), SOCKS5 (`CONNECT` + `UDP ASSOCIATE` с ATYP `0x03`), HTTP/HTTPS `CONNECT` (включая fallback на классические кривые TLS), локальная совместимость (SNI-разбиение `tlsrec`, QUIC v2 Initial decoy) и кэш Android Conscrypt CA.
- **Изоляция DNS:** перехват UDP и TCP (`:53`), маршрутизация DoH/DoT/UDP/TCP DNS через разрешённый узел (в том числе поверх HTTP/HTTPS/SOCKS5-прокси), раздельный кэш по узлу/сети/политике, защита от DNS-rebinding и декодирование chunked HTTP DoH-ответов.
- **Android-приложение (`org.bootfi.android`, `minSdk 29`, `targetSdk 35`):** 7 Compose-экранов, хранение секретов в `AndroidKeyStore` AES-256-GCM, импорт WireGuard `.conf` и прокси-URI, именованные профили, SAF-экспорт/импорт, плитка Quick Settings (с поддержкой блокировки экрана и Lockdown), автозапуск и встроенная проверка обновлений из GitHub Releases с верификацией SHA-256.
- **Автоматизация и релизы:** стенд `bootfi-bench` (`S01`–`S13`), скрипт аудита Debug/Release APK (`scripts/audit-apk.py`), скрипт гигиены индекса (`scripts/check-repo-hygiene.py`), CI и автоматический release-pipeline в `.github/workflows/`.
