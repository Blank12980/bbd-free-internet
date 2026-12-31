# BootFI

**Русский** | [English](README.en.md)

[![BootFI CI](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Blank12980/bbd-free-internet?label=Release)](https://github.com/Blank12980/bbd-free-internet/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Android](https://img.shields.io/badge/Android-10%2B%20(API%2029%E2%80%9335)-3DDC84.svg)](android/app/build.gradle.kts)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)

**Единая система маршрутизации и защиты трафика для Android (без root).** BootFI позволяет точно задать, какой трафик обязан идти через ваш доверенный туннель или прокси, где разрешён прямой выход и как работает локальная совместимость — с жёсткой fail-closed изоляцией на уровне каждого потока и понятным объяснением каждого решения.

## Основные возможности

- **Работа «из коробки» через слоёные доменные профили и автоподбор стратегий:** по умолчанию включён базовый пакет **Base Pack** (YouTube/Telegram/Discord/WhatsApp) с локальным обходом DPI и поддержкой Telegram WS/CF Relay; дополнительные пакеты (**Соцсети**, **ИИ-сервисы** и пользовательские профили) с приоритетом `▲`/`▼` открываются при наличии активного внешнего узла (VPN, прокси или WSS Relay). Раз в **6 часов** BootFI перепроверяет стратегии для конкретных сервисов и хостов. Устойчивые сбои одного сервиса запускают поиск раньше. При потере связи или ошибке диагностики BootFI сохраняет рабочие настройки и делает до трёх повторов за полчаса. Ответы HTTP 5xx сами по себе поиск не запускают.
- **Политики по приложениям и Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`):** правила по приложениям работают **строго вручную** (исключены из автоподбора, с опциональным per-app DoH/DNS override) и по умолчанию приоритетнее доменных профилей (`APP_RULES_FIRST`, переключаемо на `DOMAIN_PROFILES_FIRST`). Обязательные правила туннелирования никогда не откатываются «втихую» на прямой выход; неизвестные UID блокируются по принципу fail-closed (`UnknownOwnerFailClosed`).
- **Нативное Rust-ядро + Android `VpnService` + расширенные транспорты:** userspace-стек TCP/IP (`smoltcp`), WireGuard (`boringtun`) с **AmneziaWG 1.0/2.0/3.1**, **VLESS / REALITY**, **Hysteria2** (QUIC/H3 + Salamander), **WARP / MASQUE H3**, **TrustTunnel**, **AnyTLS**, **TURN**, **WebRTC SFU** (чистый Rust), **WebTunnel**, **XHTTP** (H2 `stream-one` + миграция URL), **XDRIVE** (S3 SigV4 + E2E AEAD), **DnsTunnel** (ARQ / TCP-53 / HTTPS RR), подписанные модули **`W.A.T.E.R.` (`wasmi`)**, **`UnifiedPush`** bootstrap (без GMS) и опциональный хук `URnetworkSdk.aar` ([подробности](docs/advanced-transports.md), [serverless-релей](docs/serverless-relay.md), [GitHub Actions агрегатор](docs/proxy-aggregator-workflow.md)).
- **Чистый DNS без использования для обхода блокировок:** перехват UDP/TCP DNS (`:53`), маршрутизация шифрованного DoH/DoT через разрешённый узел (включая `Balanced` с запасным DoH без утечки plain UDP), кэш DNS с раздельными ключами по узлам и защитой от DNS-rebinding, обнаружение конфликта системного Private DNS и точное определение стороннего VPN (с фильтрацией неактивных IMS/VoWiFi IPsec-сетей).
- **Универсальный личный Cloudflare Worker (`workers/personal-gateway/`):** **1-click автодеплой прямо из BootFI** через прямой Cloudflare API v4 (предзаполненная ссылка минимального токена без сохранения на диске, 7-стадийный прогресс, встроенные ES-модули, бесплатный KV для синхронизации и fallback на `Deploy to Cloudflare` / Wrangler CLI) и независимые переключатели 8 ролей в **Настройках воркера** — релей трафика (`WSS`, `XHTTP` H2/`packet-up`, `XDRIVE` `BXD1`, `VLESS-WS`), Telegram WS (`/apiws/<sub-token>`), приватный DoH (`/dns-query/<sub-token>`), телеметрия v2 и ASN-приоры (`/v2/priors`), зеркало обновлений APK (`/updates/*` с локальной проверкой SHA-256 и подписи), диагностический маяк 20 КБ (`/diag/*`), Cloudflare Realtime TURN (`/turn/credentials`) и E2EE-синхронизация профиля (`/sync/profile`, PBKDF2 + AES-256-GCM). Мастер-токен `RELAY_TOKEN` хранится только в `AndroidKeyStore` и никогда не попадает в `ProfileConfig` JSON.
- **Прозрачное распределение трафика, временные оверлеи AutoTune и Центр приватности:** главный экран раздельно показывает трафик через **Прямой выход**, **Туннель/Прокси**, **Блокировано** и **Сбои DNS** без домыслов о конкретном узле в заголовке; фоновый автоподбор работает как неразрушающий временный оверлей (с откатом «Вернуть мой» или явным сохранением в профиль), локальная история качества ограничена заданным сроком хранения (`Только в сессии` по умолчанию), а добровольные согласия управляются независимо в **Приватность и данные**.
- **Секреты в Android Keystore и безопасная диагностика:** ключи WireGuard и пароли прокси шифруются `AES/GCM/NoPadding` в `AndroidKeyStore` и полностью отсутствуют в экспортируемых профилях и диагностических отчётах.
- **Поддержка 16 KB страниц памяти и импорт конфигов:** `minSdk 29`, `targetSdk 35`, `foregroundServiceType="systemExempted"`, 16 KB ELF-выравненные `.so` для `arm64-v8a`, `x86_64`, `armeabi-v7a`, импорт WireGuard / AmneziaWG `.conf` и URI `socks5://`/`http://`/`https://`, несколько именованных профилей и проверка обновлений через GitHub Releases с верификацией SHA-256.

### Что проверяет автоподбор

На главном экране нажмите на сервис, чтобы увидеть результаты по адресам и запустить проверку только для него. Если настроена отдельная проверка функции, например Discord Gateway, BootFI проверит её. «Проверить всё» запускает общий подбор. Работающие подключения остаются открытыми при смене автоматически подобранного маршрута.

Если повтор назначен, на экране видны оставшееся время и кнопка паузы. Срок, который попросил выдержать сервер, действует и при ручном запуске. Без разрешения на фоновые проверки BootFI ждёт ваших действий. При входе через публичный Wi-Fi сначала завершите авторизацию в сети. Кнопка возврата своих настроек приостанавливает автоподбор до возобновления или нового подключения VPN.

BootFI сопоставляет адреса IPv4 и IPv6 по результату TLS и проверки сервиса. При сбоях доступны шесть вариантов раннего разделения ClientHello. В диагностике Discord отдельно проверяется приветствие Gateway. Качество звонков оценивается по наблюдаемому двустороннему UDP. Успешная проверка страницы или миниатюры не гарантирует воспроизведение видео.

Полная диагностика может проверить QUIC v1 и v2, если для цели разрешены пробы QUIC и UDP/443. `UDP` и `VN` означают ответ без подтверждённого соединения, `TLS ✓` подтверждает сертификат, а `HTTP/3` показывает распознанный статус. Знак `?` означает, что данных недостаточно.

Для совместимого HTTPS-прокси можно включить **CONNECT-UDP** в редакторе узла. По умолчанию он выключен. Включайте его только для доверенного узла с поддержкой HTTP/1.1 Upgrade и капсул MASQUE. Прокси получает адрес назначения и UDP-датаграммы. Обычный HTTPS CONNECT поддерживает только TCP.

## Установка и обновления (GitHub Releases)

1. Откройте [GitHub Releases](https://github.com/Blank12980/bbd-free-internet/releases) и скачайте подписанный `bootfi-vX.Y.Z-universal-release.apk` вместе с `SHA256SUMS.txt`.
2. Проверьте контрольную сумму:
   ```powershell
   certutil -hashfile bootfi-v1.7.3-universal-release.apk SHA256
   ```
3. Внутри уже установленного приложения проверка обновлений привязана к этому же репозиторию (`Система → Обновления (GitHub Releases)`): BootFI загружает релиз, сверяет SHA-256 с `SHA256SUMS.txt` и запускает системный установщик Android.

## Требования для сборки из исходников

- **Rust:** `1.82+` с целями `aarch64-linux-android`, `x86_64-linux-android`, `armv7-linux-androideabi`, компонентами `rustfmt`, `clippy`.
- **Android SDK и NDK:** платформа `android-35`, Build-Tools `35.0.0`, NDK `27.2.12479018`.
- **JDK:** JDK 17 или JDK 21 (переменная `JAVA_HOME`).
- **Node.js:** `20+` (опционально, для локального запуска тестов `workers/personal-gateway/` и `workers/telemetry-ingest/`).
- **Python:** `3.10+` для аудита APK и гигиены репозитория.

## Быстрый старт (разработка)

```powershell
# 1. Проверка Rust-workspace (форматирование, clippy, тесты и E2E-стенд S01–S13)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p bootfi-bench

# 2. Кросс-компиляция Rust JNI-ядра для arm64-v8a, x86_64, armeabi-v7a
powershell -ExecutionPolicy Bypass -File scripts\build-native-android.ps1

# 3. Unit-тесты Android, Lint и сборка APK (flavors: standard / research)
.\android\gradlew.bat -p android testStandardDebugUnitTest testResearchDebugUnitTest lintStandardDebug lintResearchDebug assembleStandardDebug assembleStandardRelease

# 4. Аудит APK (ABI, 16 KB ELF/ZIP-выравнивание, без утечек секретов) и гигиена Git
python scripts\audit-apk.py android\app\build\outputs\apk\standard\debug\app-standard-debug.apk
python scripts\check-repo-hygiene.py
```

## Карта документации

- [README.en.md](README.en.md) — обзор проекта на английском языке.
- [PASSPORT.md](PASSPORT.md) — технический паспорт репозитория: стек, структура, точные команды и соглашения.
- [ARCHITECTURE.md](ARCHITECTURE.md) — архитектура Rust-крейтов, JNI-моста, потока пакетов и инвариантов безопасности.
- [DESIGN.md](DESIGN.md) — дизайн-система Material 3, семантическая палитра, состояния компонентов и экраны.
- [DEPLOY.md](DEPLOY.md) — подпись релизов, 16 KB ELF/ZIP-аудит, GitHub Releases и откат конфигураций.
- [CHANGELOG.md](CHANGELOG.md) — история версий и заметных изменений.
- [docs/telegram-cf-worker.md](docs/telegram-cf-worker.md) — настройка персонального Telegram WS Relay (Cloudflare Worker) при IP-блоке на мобильной сети.
- [docs/serverless-relay.md](docs/serverless-relay.md) — настройка персонального WSS/XHTTP Relay (Cloudflare Workers и Google Cloud Run).
- [workers/personal-gateway/README.md](workers/personal-gateway/README.md) — деплой универсального личного Cloudflare Worker (8 ролей в одном воркере).
- [docs/advanced-transports.md](docs/advanced-transports.md) — справочник расширенных транспортов (VLESS/REALITY, Hysteria2, WARP, TrustTunnel, AnyTLS, TURN, WebRTC SFU, WebTunnel, W.A.T.E.R. v1, UnifiedPush).
- [docs/proxy-aggregator-workflow.md](docs/proxy-aggregator-workflow.md) — GitHub Actions агрегатор подписанных Ed25519 подписок.
- [docs/plugins.md](docs/plugins.md) — система гибридных плагинов Rust/WASM (`.bfplug`, `bootfi-plugin-sdk`, 11 хуков, подписи Ed25519 и Android UI).
- [CONTRIBUTING.md](CONTRIBUTING.md) и [SECURITY.md](SECURITY.md) — правила контрибуции и раскрытия уязвимостей.

## Лицензия

Проект распространяется по лицензии [Apache-2.0](LICENSE-APACHE).
