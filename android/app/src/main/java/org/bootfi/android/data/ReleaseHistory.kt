package org.bootfi.android.data

object BootfiProjectInfo {
    const val NAME = "BootFI"
    const val AUTHOR = "Blank12980"
    const val AUTHOR_URL = "https://github.com/Blank12980"
    const val REPO = "Blank12980/bbd-free-internet"
    const val REPO_URL = "https://github.com/Blank12980/bbd-free-internet"
    const val RELEASES_URL = "https://github.com/Blank12980/bbd-free-internet/releases"
    const val LICENSE = "Apache-2.0"
}

data class ReleaseHistoryEntry(
    val tag: String,
    val date: String,
    val badgeRu: String,
    val badgeEn: String,
    val notesRu: List<String>,
    val notesEn: List<String>,
    val isCurrent: Boolean = false,
) {
    fun badge(isRussian: Boolean): String = if (isRussian) badgeRu else badgeEn
    fun notes(isRussian: Boolean): List<String> = if (isRussian) notesRu else notesEn
}

object BootfiReleaseHistory {
    val BUNDLED_RELEASES: List<ReleaseHistoryEntry> = listOf(
        ReleaseHistoryEntry(
            tag = "v1.7.6",
            date = "2027-01-02",
            badgeRu = "Текущая",
            badgeEn = "Current",
            isCurrent = true,
            notesRu = listOf(
                "Умный поиск стратегий в живом трафике: двухуровневый детектор зависаний (`TlsRecordCursor` + `SessionTrafficMonitor`), 3 исхода подтверждения (`>= 64 КиБ` или чистый EOF сервера), координатор `wait_and_claim_next` с лимитом `<= 10` рукопожатий/10 с и `<= 2` искателями, общая хеджированная гонка `tcp_compat_race.rs` с атрибуцией проигравших и единый поиск для AUTO/явного режимов по всем 49 стратегиям.",
                "Ускорение и точность AutoTune: кооперативное разбиение каталога по группам `(failure_kind, ipv6, cdn)`, RTT-адаптивные таймауты (`650–2100 мс`), двухступенчатый отбор (`ServerHello → L7 / >= 64 КиБ` + 2× подтверждение) и проба постквантового браузерного ClientHello ~1940 Б (ML-KEM-768).",
                "Матрица отказов и байесовское обучение: `ObservedFailureKind → FailureAction`, байесовский скоринг с 24-часовым полураспадом в `NetworkKnowledgeStore` (`<= 64 КиБ`), автоприменение `/v2/priors` (вес `<= 6`) и встроенные приоры, отключение `BootFI-Nano` по умолчанию (`nano_live_enabled = false`) и ограниченный перебор параметров в research AutoTune.",
                "Новые стратегии для зависаний 16–34 КиБ и QUIC: `FakeTtlWhitelist` (полный клон ClientHello с разрешённым SNI, измеренный `TTL = clamp(hops - 2, 2, 16)` при `>= 4` хопах), детерминированный ложный CRYPTO-фрейм в QUIC Initial с контролем MTU, пробы `probe_quic_decoy_v2`/`probe_quic_fake_crypto` и 5 дополнительных стратегий в `WAVE2_STRATEGIES`/`AUTO_CHAIN`.",
                "Тестовый стенд, метрики и выключатели: постоянные тесты поиска (`test-hooks`), Linux `netns` DPI-стенд и ночной CI (`nightly-search.yml`), локальные метрики качества поиска в `DiagnosticSnapshot` и 14 независимых выключателей отката `StrategySearchFlags`.",
            ),
            notesEn = listOf(
                "Smarter live strategy search: two-level stall detector (`TlsRecordCursor` + `SessionTrafficMonitor`), 3-outcome verification (`>= 64 KiB` or clean server EOF), shared `wait_and_claim_next` coordinator (`<= 10` handshakes/10s, `<= 2` active searchers), unified hedged race (`tcp_compat_race.rs`) with full loser attribution, and unified 49-strategy search across AUTO and explicit modes.",
                "Faster and more accurate AutoTune: cooperative catalog sharding per `(failure_kind, ipv6, cdn)` group, RTT-adaptive timeouts (`650–2100 ms`), two-stage selection (`ServerHello → L7 / >= 64 KiB` + 2× confirmation), and ~1940 B post-quantum ML-KEM-768 ClientHello probing.",
                "Failure-action matrix and Bayesian ranking: `ObservedFailureKind → FailureAction`, 24h-decayed Bayesian scoring persisted in `NetworkKnowledgeStore` (`<= 64 KiB`), automatic `/v2/priors` ingestion (capped at weight `<= 6`) plus bundled defaults, `BootFI-Nano` disabled in live traffic by default (`nano_live_enabled = false`), and bounded parameter exploration in research AutoTune.",
                "New 16–34 KiB stall and QUIC evasion strategies: `FakeTtlWhitelist` (full cloned ClientHello with whitelisted SNI and measured `TTL = clamp(hops - 2, 2, 16)` for `>= 4` hops), deterministic MTU-safe QUIC Initial fake CRYPTO framing, `probe_quic_decoy_v2`/`probe_quic_fake_crypto`, and 5 previously unwired strategies added to `WAVE2_STRATEGIES`/`AUTO_CHAIN`.",
                "Test harness, metrics, and kill switches: permanent search test suites (`test-hooks`), Linux multi-hop `netns` DPI script and nightly CI (`nightly-search.yml`), local search-quality metrics in `DiagnosticSnapshot`, and 14 backward-compatible `StrategySearchFlags` rollback switches.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.5",
            date = "2027-01-02",
            badgeRu = "Банки / Стабильность",
            badgeEn = "Banking / Stability",
            isCurrent = false,
            notesRu = listOf(
                "Обход VPN для банковских приложений: встроенный каталог (`exclude_banking_apps = true`), пресет `preset_services_allowlist` («Только сервисы — банки вне VPN»), быстрая пауза VPN на 5 минут из уведомления и с Главной, опциональная автопауза при открытии банка с 4-секундным дебаунсом для SMS-OTP.",
                "Устойчивость против отключения через ~6 часов: бессрочный backoff переподключения `[5, 15, 45, 120, 300] с`, `android:stopWithTask=\"false\"`, безопасное восстановление `START_STICKY`, обработчик API 35 `onTimeout`, охлаждение фоновых проб при нехватке памяти, запись причин последнего выхода (`ApplicationExitInfo`) и переиспользуемый `DIAG_RUNTIME`.",
                "Отказоустойчивость первичной настройки, диагностики и AutoTune: частичные отчёты (`DiagPartialState`, `partial = true`), изоляция `JoinError` отдельного таргета, параллельная гонка DoH + desync-DoH + DoT 853 (2.5 с), per-SNI пауза 180 мс, per-run отмена диагностики и автоповтор при сбое во время онбординга.",
                "Ускорение TTFB (включая YouTube Shorts) и точность диагностики: keep-alive пул DoH, stale-while-revalidate DNS, иерархический кэш стратегий (`exact → suffix → category → ip → net`), хеджирование 2-й стратегии (500 мс), буферы 256 KiB и watchdog 4.5 с для видео, метрики `ttfb_ms` и `throughput_kbps` (64 KiB) и удаление глобальной утечки `TCP_MAXSEG = 88`.",
                "Безопасный zero-socket Cloudflare Worker (`index_service.js`, `http_utils.js`, `relay_tg_ws.js`, `telemetry_do.js`): нулевой импорт `cloudflare:sockets` и прокси-модулей по умолчанию, нейтральное имя `edge-sync-<6hex>`, строгий `STRICT_AUTH`/`TG_REQUIRE_SECRET` с нейтральным `404 Not Found` и шаблон контейнерного релея `workers/container-relay/` (Node 22).",
            ),
            notesEn = listOf(
                "Banking app VPN bypass: built-in catalog (`exclude_banking_apps = true`), `preset_services_allowlist` AllowList preset, 5-minute quick pause from notification and Home, and optional auto-pause on bank launch with a 4s SMS-OTP debounce.",
                "Long-running stability past ~6 hours: indefinite capped reconnect backoff `[5, 15, 45, 120, 300]s`, `android:stopWithTask=\"false\"`, safe `START_STICKY` recovery, API 35 `onTimeout`, low-memory probe cooldown, `ApplicationExitInfo` exit summaries, and shared `DIAG_RUNTIME`.",
                "Fault-tolerant onboarding, diagnostics, and AutoTune: incremental partial reports (`DiagPartialState`, `partial = true`), per-target `JoinError` isolation, concurrent DoH + desync-DoH + DoT 853 race (2.5s), 180ms per-SNI stagger, per-run cancellation, and automatic onboarding retry on transient flaps.",
                "Faster TTFB (notably YouTube Shorts) and sharper diagnostics: DoH keep-alive pooling, stale-while-revalidate DNS, hierarchical desync cache (`exact → suffix → category → ip → net`), 500ms hedged 2nd candidate, 256 KiB Video buffers and 4.5s stall watchdog, `ttfb_ms`/`throughput_kbps` ranking (64 KiB body), and removal of global `TCP_MAXSEG = 88` leakage.",
                "Clean zero-socket Cloudflare Worker (`index_service.js`, `http_utils.js`, `relay_tg_ws.js`, `telemetry_do.js`): default deploy excludes `cloudflare:sockets` and proxy modules, uses randomized `edge-sync-<6hex>` name, forces `STRICT_AUTH`/`TG_REQUIRE_SECRET` with neutral `404 Not Found`, and adds a Node 22 `workers/container-relay/` template.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.4",
            date = "2026-12-31",
            badgeRu = "Обход 16 КБ",
            badgeEn = "16 KB Bypass",
            isCurrent = false,
            notesRu = listOf(
                "Layer A — обход self-exclusion VPN при автодеплое Cloudflare Worker: добавлен защищённый Rust HTTPS-клиент (`bootfi_transport::execute_resilient_http_request`) и JNI `NativeEngine.nativeHttpRequest` (`Zeroizing<String>`), направляющий запросы через активные внешние узлы профиля и каскад `LocalCompat` DPI-desync.",
                "Layer B — автоматический обход лимита 16 КБ на стадии 4 (`CloudflareKvStagedInstaller`): при сетевом обрыве загрузки `~84 KiB` модули отправляются чанками по `6 KiB` в KV (`expiration_ttl=600`), собираются временным `~2.3 KiB` воркером на edge Cloudflare и удаляются в `finally`.",
                "Честная диагностика ошибок и совместимость: убран тихий `.getOrNull()` в `CloudflareApiProvisioner.safeCfRequest` (реальная причина сбоя без утечки токена), `Connection: close` в `UrlConnectionPersonalWorkerTransport`, `compatibility_date = \"2026-12-01\"`, `/diag/20kb` оставлен на сыром соединении для точного детекта шейпинга 16 КБ.",
            ),
            notesEn = listOf(
                "Layer A — bypasses VPN self-exclusion during Cloudflare Worker auto-deploy via protected Rust HTTPS client (`bootfi_transport::execute_resilient_http_request`) and JNI `NativeEngine.nativeHttpRequest` (`Zeroizing<String>`), routing requests through active external nodes and the `LocalCompat` DPI desync cascade.",
                "Layer B — automatic 16 KB throttle bypass for Stage 4 (`CloudflareKvStagedInstaller`): when the `~84 KiB` direct upload stalls, modules upload as `6 KiB` KV chunks (`expiration_ttl=600`), assemble on Cloudflare's edge via a temporary `~2.3 KiB` installer Worker, and delete the temporary Worker in `finally`.",
                "Preserved network diagnostics and compatibility: removed silent `.getOrNull()` in `CloudflareApiProvisioner.safeCfRequest` (real root cause with zero token leak), `Connection: close` in `UrlConnectionPersonalWorkerTransport`, `compatibility_date = \"2026-12-01\"`, and kept `/diag/20kb` on the raw socket for honest 16 KB throttle detection.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.3",
            date = "2026-12-31",
            badgeRu = "Автодеплой CF",
            badgeEn = "CF Auto-Deploy",
            isCurrent = false,
            notesRu = listOf(
                "Автодеплой универсального Cloudflare Worker прямо из BootFI через Cloudflare API v4: предзаполненная ссылка минимального токена (`account_settings:read`, `workers_scripts:edit`, `workers_kv_storage:edit`) с политикой zero-retention (токен не сохраняется на диске и стирается из памяти сразу после деплоя).",
                "7-стадийный визуальный stepper (`CloudflareAutoDeploySheet`): проверка токена и выбор аккаунта, проверка/регистрация `workers.dev`-поддомена, создание бесплатного KV для E2EE-синхронизации (graceful skip при 403), загрузка 10 встроенных ES-модулей `personal-gateway` и SQLite DO с умным повтором миграций, установка `RELAY_TOKEN`, включение маршрута и проверка `/capabilities` + маяка `20 КБ`.",
                "Режим обновления кода воркера в один клик из футера `PersonalWorkerSettingsSheet` (сохраняет `RELAY_TOKEN` и роли), точки входа в мастере CF Worker, резервная кнопка `Deploy to Cloudflare` (GitHub), регистрация `CLOUDFLARE_API_PROVISIONING` в Центре приватности и тест паритета встроенных модулей.",
            ),
            notesEn = listOf(
                "In-app 1-click auto-deploy for the universal Cloudflare Worker via direct Cloudflare API v4: prefilled minimal-scope token link (`account_settings:read`, `workers_scripts:edit`, `workers_kv_storage:edit`) with strict zero-retention (API token lives only in memory and is wiped on completion/dismiss).",
                "7-stage visual stepper (`CloudflareAutoDeploySheet`): token check & multi-account picker, `workers.dev` subdomain lookup/registration, free KV creation for E2EE sync (graceful skip on 403), multipart upload of 10 bundled `personal-gateway` ES modules & SQLite DO with smart migration retries, `RELAY_TOKEN` secret upload, route activation, and `/capabilities` + `20 KB` beacon verification.",
                "One-click worker code update mode from `PersonalWorkerSettingsSheet` footer (preserves `RELAY_TOKEN` and roles), entry points in the CF Worker wizard, `Deploy to Cloudflare` (GitHub) fallback, `CLOUDFLARE_API_PROVISIONING` privacy registry entry, and asset parity CI test.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.2",
            date = "2026-12-31",
            badgeRu = "CF Worker / Приоры",
            badgeEn = "CF Worker / Priors",
            isCurrent = false,
            notesRu = listOf(
                "Универсальный личный Cloudflare Worker (`workers/personal-gateway/`): деплой один раз с SQLite DO `GatewaySessionDO` и 8 ролями в одном воркере — релей трафика (`WSS`, `XHTTP` H2/`packet-up`, `XDRIVE` `BXD1`, `VLESS-WS`), Telegram WS (`/apiws/<secret>`), приватный DoH (`/dns-query/<secret>`), телеметрия v2 и ASN-приоры, зеркало обновлений APK, маяк 20 КБ, Cloudflare Realtime TURN и E2EE-синхронизация профиля.",
                "Замкнутый цикл ASN-приоров в `workers/telemetry-ingest/`: таблица `asn_strategy_stats`, Laplace-ранжирование, сброс `meta/priors_v2.json` по `alarm()`, `GET /v2/priors` и `GET /v2/bootstrap`, обновление `compatibility_date = \"2026-12-31\"`.",
                "Android-управление личным воркером: 3-шаговый мастер с живым `Probe`, шторка настроек всех 8 ролей (`PersonalWorkerSettingsSheet`), деривация sub-token'ов и VLESS UUID (мастер-токен `RELAY_TOKEN` остаётся только в `AndroidKeyStore` и защищён от GC), E2EE-синхронизация (`PBKDF2-120k + AES-256-GCM`) и зеркало обновлений в `GitHubUpdater` с сохранением проверок SHA-256 и подписи APK.",
                "Исправления багов: сохранение query-параметров (`?proxyip=...`) в Rust `xhttp`, контракт `?dst=` + timing-safe SHA-256 auth в шаблонах `docs/serverless-relay.md`, замена заглушек `501` на рабочие шаблоны в мастере CF Worker, фикс интерполяции строк Kotlin в `ConnectionWizardProtocolViews.kt` и честный переключатель пакетов Соцсети/ИИ.",
            ),
            notesEn = listOf(
                "Deploy-once Universal Personal Cloudflare Worker (`workers/personal-gateway/`): zero-dependency ESM Worker with SQLite DO `GatewaySessionDO` combining 8 roles — Traffic Relay (`WSS`, `XHTTP` H2/`packet-up`, `XDRIVE` `BXD1`, `VLESS-WS`), Telegram WS (`/apiws/<secret>`), Private DoH (`/dns-query/<secret>`), Telemetry v2 & ASN Priors, APK Update Mirror, 20 KB Diag Beacon, Cloudflare Realtime TURN, and E2EE Profile Sync.",
                "Closed-loop ASN priors in `workers/telemetry-ingest/`: `asn_strategy_stats` SQLite table, Laplace ranking, `meta/priors_v2.json` flush via `alarm()`, `GET /v2/priors` and `GET /v2/bootstrap`, and `compatibility_date = \"2026-12-31\"`.",
                "Android personal Worker management: 3-step universal wizard with live `Probe`, `PersonalWorkerSettingsSheet` toggling all 8 roles, deterministic sub-token & VLESS UUID derivation (master `RELAY_TOKEN` stays strictly in `AndroidKeyStore` and protected from GC), E2EE sync (`PBKDF2-120k + AES-256-GCM`), and `GitHubUpdater` mirror keeping local SHA-256 and APK signature checks enforced.",
                "Bug fixes: preserved query parameters (`?proxyip=...`) in Rust `xhttp`, fixed `?dst=` and timing-safe SHA-256 auth in `docs/serverless-relay.md`, replaced `501` wizard stubs with working templates, fixed Kotlin string interpolation bugs in `ConnectionWizardProtocolViews.kt`, and replaced misleading Social/AI auto-route text with an explicit opt-in switch.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.1",
            date = "2026-12-27",
            badgeRu = "Доступность / Статистика",
            badgeEn = "A11y / Wellbeing",
            isCurrent = false,
            notesRu = listOf(
                "Режим для дальтоников (`ColorBlindMode`): 5 режимов (`Обычный`, `Дейтеранопия`, `Протанопия`, `Тританопия`, `Монохром`), палитры Okabe-Ito / бирюза-розовый-малиновый / ступени яркости во всех 4 темах (`>= 4.5:1` AA / `>= 7.0:1` AAA), адаптация акцента, `chartPalette` и штриховка для монохрома.",
                "Обязательная новогодняя/зимняя тема (`25 дек – 7 янв`, акцент `#38BDF8`, `HolidayFxCanvas`, `FairyLightsBar` без возможности отмены), одноразовые автосворачивающиеся плашки праздников и значимых IT-дат (`EphemeralDatePopupOverlay` + `DateEventDetailSheet`, включаемый переключатель в Центре приватности).",
                "Полностью удалён раздел «Уведомления и календарь» из UI (`NotificationsCalendarSheet.kt`, колокольчик в TopBar, строка в `SettingsHubMenu`, 15 неиспользуемых строк EN/RU) и постоянные баннеры праздников/истории с Главной.",
                "Опциональный локальный учёт экранного времени и посещённых сайтов (по умолчанию выключен): Usage Access + BootFI VPN (DNS/TLS SNI/QUIC/HTTP Host, `SiteActivityTracker`, JNI `nativeSetSiteTrackingEnabled`/`nativeDrainSiteVisits`) + опциональный `BootfiSiteAccessibilityService` (только URL-бары браузеров), 5 `Canvas`-графиков, фильтры, группировка по корневому домену, исключения, экспорт JSON/CSV и полная очистка.",
            ),
            notesEn = listOf(
                "Color blindness mode (`ColorBlindMode`): 5 modes (Standard, Deuteranopia, Protanopia, Tritanopia, Monochrome) using Okabe-Ito / teal-rose-crimson / luminance-stepped palettes across all 4 themes (`>= 4.5:1` AA / `>= 7.0:1` AAA), accent adaptation, `chartPalette`, and monochrome hatch patterns.",
                "Mandatory Dec 25 – Jan 7 New Year/winter UI (`#38BDF8`, `HolidayFxCanvas`, `FairyLightsBar` with no opt-out), plus one-time auto-collapsing holiday greeting and toggleable significant IT date popups (`EphemeralDatePopupOverlay` + `DateEventDetailSheet`, toggle in Privacy Center).",
                "Completely removed the Notifications & Calendar UI section (`NotificationsCalendarSheet.kt`, TopBar bell icon, `SettingsHubMenu` row, 15 unused EN/RU strings) and persistent Home holiday/history banners.",
                "Optional on-device Screen Time & Visited Sites tracking (off by default): Usage Access + BootFI VPN (DNS/TLS SNI/QUIC/HTTP Host, `SiteActivityTracker`, JNI `nativeSetSiteTrackingEnabled`/`nativeDrainSiteVisits`) + optional `BootfiSiteAccessibilityService` (URL bars only), 5 `Canvas` charts, filters, root-domain grouping, exclusions, JSON/CSV export, and full wipe.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.7.0",
            date = "2026-12-27",
            badgeRu = "Питание / Плагины",
            badgeEn = "Power / Plugins",
            isCurrent = false,
            notesRu = listOf(
                "Стабильность во сне/Doze и раздел «Энергосбережение»: `PowerSaveMode` и поприложенческие политики активности (`ALWAYS_ACTIVE` / `BALANCED` / `ECO`), `poll(-1)` wake-pipe и счётчик дропов `UnixFdTun`, pinned `Sleep`, `nativeNotifyPowerState`, восстановление автозапуска на `ACTION_USER_UNLOCKED`/`ACTION_MY_PACKAGE_REPLACED`.",
                "Укрепление безопасности и телеметрии: Ed25519-подпись `docs/telemetry-config.json` (`sign-manifest`/`verify-manifest`), `X-BootFI-PoW` v1 + rate limiting + SQLite `TelemetryAggregatorDO` в Cloudflare Worker, проверка токена `UnifiedPushReceiver`, `AES-GCM` `AAD` в `SecretStore`.",
                "Event-driven мост WASM-плагинов (`WasmHostReadiness` без `80ms`/`5ms` поллинга на соединение), Sim-to-Real `BootFI-Nano` (`sni_micro_ladder` и `--export-dpi-lab-jsonl`), `scripts/tests` в CI/release, `.gitattributes`, свежий `README.en.md` и `0` подавлений `too_many_arguments` в `core/`.",
                "Гибридная система плагинов Rust/WASM ABI v1 (`bootfi.plugin/v1`): SDK, песочница `wasmi`, Ed25519-подписи, dev SHA-256 pinning, 7 JNI-методов, экран «Плагины Rust» и тип узла `Plugin`.",
                "Минимализм UI «Quiet Pure», аудит безопасности и стабильности (80 фиксов), покрытие тестами `> 50%` во всех слоях и декомпозиция кода (`<= 800` строк).",
            ),
            notesEn = listOf(
                "Sleep/Doze stability & Power Saving settings: `PowerSaveMode` and per-app activity policies (`ALWAYS_ACTIVE` / `BALANCED` / `ECO`), `UnixFdTun` `poll(-1)` wake-pipe and drop counter, pinned `Sleep`, `nativeNotifyPowerState`, and `ACTION_USER_UNLOCKED`/`ACTION_MY_PACKAGE_REPLACED` recovery.",
                "Security & telemetry hardening: Ed25519-signed `docs/telemetry-config.json` (`sign-manifest`/`verify-manifest`), `X-BootFI-PoW` v1 + rate limiting + SQLite `TelemetryAggregatorDO` in the Cloudflare Worker, `UnifiedPushReceiver` token checks, and `SecretStore` `AES-GCM` `AAD`.",
                "Event-driven WASM plugin bridge (`WasmHostReadiness`, no per-connection `80ms`/`5ms` polling), `BootFI-Nano` Sim-to-Real (`sni_micro_ladder` and `--export-dpi-lab-jsonl`), `scripts/tests` in CI/release, `.gitattributes`, synced `README.en.md`, and `0` `too_many_arguments` allows in `core/`.",
                "Hybrid Rust/WASM plugin system ABI v1 (`bootfi.plugin/v1`): SDK, `wasmi` sandbox, Ed25519 signatures, dev SHA-256 pinning, 7 JNI methods, Rust Plugins screen, and `Plugin` node kind.",
                "Quiet Pure UI minimalism, security/stability audit (80 fixes), `> 50%` test coverage across all layers, and full modularization (`<= 800` lines).",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.6.2",
            date = "2026-12-25",
            badgeRu = "BugHunt",
            badgeEn = "BugHunt",
            isCurrent = false,
            notesRu = listOf(
                "DPI-обход и Strategy IR v1: 6-уровневая сортировка Phase 3 в ir_executor, корректное размещение oob_byte и Disorder TTL в FakeDecoy, ранний выход should_trigger_ir до Phase 1, MIN_WINDOW_CLAMP_BYTES = 1024, валидация QUIC Initial SNI и защита DesyncFirstWriteStream / UDP decoy в LocalCompat.",
                "InBandOrchestrator: разделение стратегий по (host, протокол), сигнал HandshakeTimeout, строгий разбор HTTP DPI-редиректов, монотонный SystemClock и продвижение проверенной стратегии в AUTO-плане.",
                "Автономный подбор и AutoTune: фильтр tls_record_split и наследование штрафов категорий в diagnostics.rs, сохранение привязок alt-port 8443, case-insensitive VerifyOnly, защита partial merge и interruptedRetry, исключение reserve-only успехов из schedulerSuccesses и синхронный откат RouteTrials.",
                "Отказоустойчивость ядра (RouteEngine, DNS, WASM, PCAP): фильтрация voice_silence и auto_routing в select_route_with_fallbacks, вытеснение last_good и эскалация blackhole 30s -> 300s, RFC 1035/Content-Length валидация DoH/DoT, изоляция DohWinnerCache по (node, dns_fp), DoT desync fallback, фикс deadlock в WasmTransportStream::poll_read и обход IPv4/IPv6 фрагментов в pcap_ring.",
                "Адаптивность Android: отслеживание смены hostname privateDnsServer, вызов onNetworkChanged вне refreshLock, переякорение baselineUsefulBytes и обработка сброса счётчиков в ProfileApplyTracker, чистый readyProfileRaw при REBUILD_TUN и фильтрация handleNativeEvent по activeSessionId.",
            ),
            notesEn = listOf(
                "DPI bypass & Strategy IR v1: 6-tier Phase 3 precedence in ir_executor, correct oob_byte and Disorder TTL placement in FakeDecoy, early should_trigger_ir exit before Phase 1, MIN_WINDOW_CLAMP_BYTES = 1024, QUIC Initial SNI validation, and DesyncFirstWriteStream / UDP decoy safeguards in LocalCompat.",
                "InBandOrchestrator: per-(host, protocol) isolation, HandshakeTimeout signal, hardened HTTP DPI redirect parsing, monotonic SystemClock timestamps, and AUTO-plan promotion of proven strategies.",
                "Autonomous strategy selection & AutoTune: tls_record_split filtering and parent-category penalty inheritance in diagnostics.rs, preserved alt-port 8443 bindings, case-insensitive VerifyOnly, partial merge and interruptedRetry preservation, reserve-only exclusion from schedulerSuccesses, and synchronized RouteTrials rollback.",
                "Core fault tolerance (RouteEngine, DNS, WASM, PCAP): voice_silence and auto_routing enforcement in select_route_with_fallbacks, last_good eviction and 30s -> 300s blackhole escalation, RFC 1035/Content-Length validation for DoH/DoT, DohWinnerCache isolation by (node, dns_fp), DoT desync fallback, WasmTransportStream::poll_read deadlock fix, and IPv4/IPv6 fragment handling in pcap_ring.",
                "Android adaptivity: privateDnsServer hostname change detection, onNetworkChanged dispatch outside refreshLock, ProfileApplyTracker offline baseline re-anchoring and counter-reset failure detection, clean readyProfileRaw on REBUILD_TUN, and activeSessionId filtering in handleNativeEvent.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.6.1",
            date = "2026-12-24",
            badgeRu = "WhatsApp / Сеть",
            badgeEn = "WhatsApp / Net",
            isCurrent = false,
            notesRu = listOf(
                "WhatsApp: разбор и сборка разделённых Noise-заголовков ED/WA, двунаправленное ожидание ответа вместо read-timeout и обход OOB-десинхронизации для бинарного трафика на 443/5222.",
                "Исправлен расчёт prefer_direct с учётом извлечённого SNI и убран deadlock однопопыточного режима AUTO для не-TLS потоков.",
                "Android VPN: добавлены setMetered(false) и setUnderlyingNetworks(null) — убраны ложные предупреждения «Нет интернета» на Wi-Fi.",
                "Исключены системные пакеты проверки связности (captiveportallogin/networkstack) в AutoDirectAllowed (AllApps/DenyList), добавлен прямой проход /generate_204 и мгновенный RST/ICMP на не-53 запросы к виртуальным TUN/DNS адресам (:853).",
                "Дедупликация и идемпотентность NotifyNetworkChange по поколению сети, default_backup_doh_endpoints() для CleanDoh, гистерезис DohWinnerCache и параллельная гонка backup DoH через JoinSet.",
            ),
            notesEn = listOf(
                "WhatsApp: split ED/WA Noise header parsing and reassembly, bidirectional handshake wait instead of blocking read timeouts, and OOB desync bypass for binary chat traffic on ports 443/5222.",
                "Applied extracted TLS SNI to prefer_direct decisions and removed the single-attempt AUTO deadlock for non-TLS flows.",
                "Android VPN: set setMetered(false) and setUnderlyingNetworks(null) to eliminate false \"No internet\" warnings on Wi-Fi.",
                "Excluded system connectivity packages (captiveportallogin/networkstack) under AutoDirectAllowed (AllApps/DenyList), passed /generate_204 probes unmodified, and returned instant RST/ICMP for non-53 traffic to virtual TUN/DNS addresses (:853).",
                "Made NotifyNetworkChange idempotent and deduplicated by network generation, added default_backup_doh_endpoints() to CleanDoh, added 2-strike hysteresis to DohWinnerCache, and raced backup DoH servers in parallel via JoinSet.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.6.0",
            date = "2026-12-23",
            badgeRu = "IR v1 / Nano",
            badgeEn = "IR v1 / Nano",
            isCurrent = false,
            notesRu = listOf(
                "Strategy IR v1: компактный 5–20-байтовый байткод примитивов, валидатор, протокольная Action Mask и единый исполнитель ir_executor.rs.",
                "Встроенная int8-модель BootFI-Nano v0.1 (4,13 КиБ весов, 0 внешних ML-зависимостей) в Rust-ядре.",
                "Telemetry v2 + Cloudflare Worker v2: 15-минутное квантирование, TCP_INFO / IP_RECVTTL, rst_latency_ratio, контрфактическая разметка root_cause и 5–10% exploration.",
                "Общая интеграция ir_executor в стенд dpi_lab.rs с экспортом эпизодов в JSONL формата TelemetryEventV2.",
                "Каналы сборки Standard и Research: карточка согласия с инспектором сырого JSON в онбординге, бейдж RESEARCH и сброс буфера в 1 тап.",
            ),
            notesEn = listOf(
                "Strategy IR v1: compact 5–20 byte primitive bytecode, validator, protocol Action Mask, and unified ir_executor.rs engine.",
                "Embedded int8 BootFI-Nano v0.1 model (4.13 KiB weights, zero external ML dependencies) in the Rust core.",
                "Telemetry v2 + Cloudflare Worker v2: 15-minute bucketing, TCP_INFO / IP_RECVTTL, rst_latency_ratio, counterfactual root_cause labeling, and 5–10% exploration.",
                "Unified ir_executor integration inside dpi_lab.rs with TelemetryEventV2 JSONL episode export.",
                "Standard and Research Android flavors: onboarding consent card with raw JSON inspector, RESEARCH badge, and 1-tap disable & buffer wipe.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.5.0",
            date = "2026-12-22",
            badgeRu = "UI v2.5",
            badgeEn = "UI v2.5",
            isCurrent = false,
            notesRu = listOf(
                "Новый интерфейс Material 3 Expressive и 25 оптимизированных Canvas-диаграмм на едином корневом таймере.",
                "Выравнена адаптивная вёрстка всех экранов, карточек, таблиц, диаграмм и шторок под узкие экраны.",
                "Добавлены DPI Lab, центр AutoTune (UCB1), единый мастер подключений и календарь сезонных тем/IT-хроники.",
                "Телеметрия переведена на манифест без захардкоженного Worker URL (opt-in по умолчанию выключена).",
                "Исправлены краш вкладки «Календарь», Noise-хэндшейк WhatsApp, AutoTune/диагностика и 3 итерации BugHunt.",
            ),
            notesEn = listOf(
                "Material 3 Expressive UI overhaul with 25 optimized Compose Canvas diagrams on a unified frame clock.",
                "Aligned adaptive layouts across screens, cards, diagrams, and bottom sheets for narrow displays.",
                "Added DPI Lab, AutoTune Center (UCB1), unified Connection Wizard, and seasonal themes / IT history calendar.",
                "Switched opt-in telemetry to manifest-based config with no hardcoded Worker URL (off by default).",
                "Fixed Calendar tab crash, WhatsApp Noise handling, AutoTune/diagnostics, and 3 BugHunt iterations.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.4.3",
            date = "2026-12-20",
            badgeRu = "Безопасность",
            badgeEn = "Security",
            isCurrent = false,
            notesRu = listOf(
                "44 исправления безопасности, транспортов, движка, JNI и Android.",
                "Закрыты обходы MandatoryTunnel, allow_direct=false и Strict Kill Switch через доменные профили.",
                "Усилена изоляция SecretRef при импорте, добавлены dataExtractionRules (API 31+) и zeroize строк в JNI.",
                "REALITY: Ed25519 CertificateVerify, XDRIVE: S3 SigV4 + E2E AEAD v2, WASM: лимиты памяти и fuel.",
                "Починен Always-On VPN и парсинг link-local IPv6 DNS в NetworkMonitor.",
            ),
            notesEn = listOf(
                "44 security, transport, engine, JNI, and Android fixes.",
                "Closed MandatoryTunnel, allow_direct=false, and Strict Kill Switch bypass paths via domain profiles.",
                "Hardened SecretRef isolation on import, added dataExtractionRules (API 31+), and zeroized JNI secret strings.",
                "REALITY: Ed25519 CertificateVerify, XDRIVE: S3 SigV4 + E2E AEAD v2, WASM: memory and fuel caps.",
                "Fixed Always-On VPN handling and link-local IPv6 DNS parsing in NetworkMonitor.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.4.2",
            date = "2026-12-20",
            badgeRu = "Телеметрия",
            badgeEn = "Telemetry",
            notesRu = listOf(
                "Опциональная анонимная телеметрия диагностик (выключена по умолчанию) в Центре приватности.",
                "Батчевая отправка обезличенных таймингов проб и стратегий в Cloudflare Worker → R2.",
                "Ограничение на тарифицируемых сетях и мгновенная очистка буфера при отзыве согласия.",
            ),
            notesEn = listOf(
                "Optional anonymous diagnostics telemetry (off by default) in Privacy Center.",
                "Batched gzipped upload of anonymized probe timings and strategies to Cloudflare Worker → R2.",
                "Metered-network throttling and immediate buffer wipe on consent revocation.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.4.1",
            date = "2026-12-20",
            badgeRu = "AutoTune",
            badgeEn = "AutoTune",
            notesRu = listOf(
                "Адресная перепроверка затронутого сервиса или функции вместо полного сброса.",
                "Учёт Retry-After (429/503) и HTTP 407 от внешнего прокси без лишнего перебора desync.",
                "Единая модель статусов для Главной, деталей и онбординга.",
            ),
            notesEn = listOf(
                "Targeted re-checks for the affected service or feature instead of full resets.",
                "Honors Retry-After (429/503) and HTTP 407 proxy auth without pointless desync loops.",
                "Unified status projection shared across Home, details sheet, and onboarding.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.4.0",
            date = "2026-12-19",
            badgeRu = "Транспорты",
            badgeEn = "Transports",
            notesRu = listOf(
                "VLESS / REALITY, Hysteria2, WARP / MASQUE H3, TrustTunnel и AnyTLS v2.",
                "Каскад 2-го эшелона: TURN Relay, WebRTC SFU, WebTunnel, DnsTunnel ARQ и XDRIVE SigV4.",
                "W.A.T.E.R. v1 WASM-транспорты, UnifiedPush bootstrap (без GMS), UCB1 MAB и DPI-лаборатория.",
            ),
            notesEn = listOf(
                "Added VLESS / REALITY, Hysteria2, WARP / MASQUE H3, TrustTunnel, and AnyTLS v2.",
                "Tier-2 cascade: TURN Relay, WebRTC SFU, WebTunnel, DnsTunnel ARQ, and XDRIVE SigV4.",
                "W.A.T.E.R. v1 WASM transports, GMS-free UnifiedPush bootstrap, UCB1 MAB, and DPI Lab.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.3.0",
            date = "2026-12-19",
            badgeRu = "WASM & AWG",
            badgeEn = "WASM & AWG",
            notesRu = listOf(
                "3 новых opt-in согласия безопасности для WASM, ProxyPool и DnsTunnel.",
                "AmneziaWG 2.0/3.1 (поля s3/s4, диапазоны h1..h4, CPS i1..i5).",
                "Шифрованный DNS-туннель X25519 + ChaCha20-Poly1305 поверх IN TXT.",
            ),
            notesEn = listOf(
                "3 new opt-in safety consents for WASM, ProxyPool, and DnsTunnel.",
                "AmneziaWG 2.0/3.1 (s3/s4, h1..h4 ranges, CPS i1..i5).",
                "Encrypted X25519 + ChaCha20-Poly1305 DNS tunnel over IN TXT.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.2.0",
            date = "2026-12-19",
            badgeRu = "3-Lock",
            badgeEn = "3-Lock",
            notesRu = listOf(
                "3-уровневый «взломщик замков» (L1 Whitelist / L2 TSPU / L3 Target Geo).",
                "14 новых non-root TCP-стратегий и адаптивное ранжирование семейств обхода.",
                "Транспорты XHTTP (SplitHTTP) и XDRIVE (S3 ring-buffer).",
            ),
            notesEn = listOf(
                "3-layer lock solver (L1 Whitelist / L2 TSPU / L3 Target Geo).",
                "14 new non-root TCP strategies and adaptive family health ranking.",
                "Added XHTTP (SplitHTTP) and XDRIVE (S3 ring-buffer) transports.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.1.1",
            date = "2026-12-18",
            badgeRu = "CF Edge",
            badgeEn = "CF Edge",
            notesRu = listOf(
                "Обход мобильных IP-блоков через 32 Anycast префикса Cloudflare Edge и альтернативные порты.",
                "1-тап кнопка включения CF Proxy (WS/80) при IP-блоке.",
            ),
            notesEn = listOf(
                "Mobile IP-block bypass via 32 Cloudflare Edge Anycast prefixes and alternate ports.",
                "1-tap CF Proxy (WS/80) toggle when IP blocking is detected.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.1.0",
            date = "2026-12-18",
            badgeRu = "QUIC v1/v2",
            badgeEn = "QUIC v1/v2",
            notesRu = listOf(
                "Раздельная диагностика QUIC v1/v2 с проверкой сертификата и HTTP/3.",
                "Опция CONNECT-UDP (MASQUE) для HTTPS-прокси.",
            ),
            notesEn = listOf(
                "Separate QUIC v1/v2 probing with TLS certificate and HTTP/3 checks.",
                "CONNECT-UDP (MASQUE) option for HTTPS proxies.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.0.9",
            date = "2026-12-17",
            badgeRu = "Надёжность",
            badgeEn = "Reliability",
            notesRu = listOf(
                "Фоновый автоподбор сначала проверяет известный вариант для цели.",
                "До 3 повторов за 30 минут при потере сети без сброса рабочих настроек.",
            ),
            notesEn = listOf(
                "Background AutoTune checks the last known working strategy first.",
                "Up to 3 retries per 30 minutes on network drops without wiping settings.",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.0.8",
            date = "2026-12-17",
            badgeRu = "WhatsApp",
            badgeEn = "WhatsApp",
            notesRu = listOf(
                "Исправлены ложные сбои www.whatsapp.com и mmg.whatsapp.net (VIP fallback).",
            ),
            notesEn = listOf(
                "Fixed false failures on www.whatsapp.com and mmg.whatsapp.net (VIP fallback).",
            ),
        ),
        ReleaseHistoryEntry(
            tag = "v1.0.7",
            date = "2026-12-16",
            badgeRu = "MTProto E2E",
            badgeEn = "MTProto E2E",
            notesRu = listOf(
                "Чистый MTProto obfuscated2 зонд (req_pq_multi → resPQ) для Telegram.",
                "Раздельная статистика ранних обрывов по сервисам и явный статус offline-сети.",
            ),
            notesEn = listOf(
                "Pure MTProto obfuscated2 probe (req_pq_multi → resPQ) for Telegram.",
                "Per-service early abort counters and explicit offline status.",
            ),
        ),
    )

    fun mapRemoteReleases(
        releases: List<GitHubReleaseDto>,
        currentVersion: String,
    ): List<ReleaseHistoryEntry> {
        val currentTag = "v${SemVer.stripChannelSuffix(currentVersion.removePrefix("v"))}"
        return releases.filter { !it.draft }.map { rel ->
            val date = rel.publishedAt.take(10).ifBlank { "" }
            val lines = ReleaseNotesFormatter.formatForDisplay(rel.body, maxLines = 10)
                .ifEmpty { listOf(rel.name.ifBlank { rel.tagName }) }
            val isCur = rel.tagName.equals(currentTag, ignoreCase = true)
            ReleaseHistoryEntry(
                tag = rel.tagName,
                date = date,
                badgeRu = if (isCur) "Текущая" else if (rel.prerelease) "Pre-release" else "Релиз",
                badgeEn = if (isCur) "Current" else if (rel.prerelease) "Pre-release" else "Release",
                notesRu = lines,
                notesEn = lines,
                isCurrent = isCur,
            )
        }
    }
}
