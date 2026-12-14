# BootFI

**Русский** | [English](README.en.md)

[![BootFI CI](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Blank12980/bbd-free-internet?label=Release)](https://github.com/Blank12980/bbd-free-internet/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Android](https://img.shields.io/badge/Android-10%2B%20(API%2029%E2%80%9335)-3DDC84.svg)](android/app/build.gradle.kts)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)

**Единая система маршрутизации и защиты трафика для Android (без root).** BootFI позволяет точно задать, какой трафик обязан идти через ваш доверенный туннель или прокси, где разрешён прямой выход и как работает локальная совместимость — с жёсткой fail-closed изоляцией на уровне каждого потока и понятным объяснением каждого решения.

## Основные возможности

- **Работа «из коробки» через слоёные доменные профили и Smart DNS:** по умолчанию активны 3 встроенных доменных профиля (**Base Pack** для YouTube/Telegram/Discord/WhatsApp, **Соцсети** для Instagram/Facebook/Threads/X/Signal/Viber и **ИИ-сервисы** для ChatGPT/Claude/Google AI/Meta AI/Grok/Perplexity/Copilot) с изменением приоритета `▲`/`▼` и пользовательскими профилями. Встроенный каталог **Smart DNS** (`18` DoH/DoT-резолверов + свои адреса) обходит геоблокировки и подмену DNS, а диагностика первопричин разделяет сбой пути (`PATH_DPI_TLS` / `PATH_DPI_16K_THROTTLE` / `PATH_IP_BLOCKED`), отказ самого сайта (`SERVICE_GEO_BLOCKED` / `SERVICE_WAF_CHALLENGE`), подмену DNS (`DNS_POISONED`) и комбинированный блок (`BOTH_PATH_AND_SERVICE`).
- **Политики по приложениям и Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`):** правила по приложениям работают **строго вручную** (исключены из автоподбора, с опциональным per-app DNS override) и по умолчанию приоритетнее доменных профилей (`APP_RULES_FIRST`, переключаемо на `DOMAIN_PROFILES_FIRST`). Обязательные правила туннелирования никогда не откатываются «втихую» на прямой выход; неизвестные UID блокируются по принципу fail-closed (`UnknownOwnerFailClosed`).
- **Нативное Rust-ядро + Android `VpnService` + Serverless WSS Relay:** userspace-стек TCP/IP (`smoltcp` с немедленным TUN ACK), IP-туннель WireGuard (`boringtun`) с опциональной обфускацией **AmneziaWG (`Jc/Jmin/Jmax/S1/S2/H1–H4`)**, SOCKS5 (`CONNECT` + `UDP ASSOCIATE`), HTTP/HTTPS `CONNECT` и **`NodeKind::WssRelay`** для персональных serverless-релеев на Google Cloud Run / Cloudflare Workers ([инструкция](docs/serverless-relay.md)), а также локальные DPI-стратегии и живая калибровка **Домашний Wi-Fi → Мобильная сеть** при первом запуске и в разделе **Профили**.
- **Изоляция DNS и системные ограничения Android:** перехват UDP/TCP DNS (`:53`), маршрутизация DoH/DoT/UDP/TCP DNS через разрешённый узел (включая проброс DoH/DoT поверх прокси и управляемые режимы резервного DNS `Strict` / `Balanced` / `MaxAvailability`), кэш DNS с раздельными ключами по узлам и защитой от DNS-rebinding, обнаружение конфликта системного Private DNS и Captive Portal (с контролируемым временным входом).
- **Прозрачное распределение трафика, временные оверлеи AutoTune и Центр приватности:** главный экран раздельно показывает трафик через **Прямой выход**, **Туннель/Прокси**, **Блокировано** и **Сбои DNS** без домыслов о конкретном узле в заголовке; фоновый автоподбор работает как неразрушающий временный оверлей (с откатом «Вернуть мой» или явным сохранением в профиль), локальная история качества ограничена заданным сроком хранения (`Только в сессии` по умолчанию), а добровольные согласия управляются независимо в **Приватность и данные**.
- **Секреты в Android Keystore и безопасная диагностика:** ключи WireGuard и пароли прокси шифруются `AES/GCM/NoPadding` в `AndroidKeyStore` и полностью отсутствуют в экспортируемых профилях и диагностических отчётах.
- **Поддержка 16 KB страниц памяти и импорт конфигов:** `minSdk 29`, `targetSdk 35`, `foregroundServiceType="systemExempted"`, 16 KB ELF-выравненные `.so` для `arm64-v8a`, `x86_64`, `armeabi-v7a`, импорт WireGuard / AmneziaWG `.conf` и URI `socks5://`/`http://`/`https://`, несколько именованных профилей и проверка обновлений через GitHub Releases с верификацией SHA-256.

## Установка и обновления (GitHub Releases)

1. Откройте [GitHub Releases](https://github.com/Blank12980/bbd-free-internet/releases) и скачайте подписанный `bootfi-vX.Y.Z-universal-release.apk` вместе с `SHA256SUMS.txt`.
2. Проверьте контрольную сумму:
   ```powershell
   certutil -hashfile bootfi-v1.0.1-universal-release.apk SHA256
   ```
3. Внутри уже установленного приложения проверка обновлений привязана к этому же репозиторию (`Система → Обновления (GitHub Releases)`): BootFI загружает релиз, сверяет SHA-256 с `SHA256SUMS.txt` и запускает системный установщик Android.

## Требования для сборки из исходников

- **Rust:** `1.82+` с целями `aarch64-linux-android`, `x86_64-linux-android`, `armv7-linux-androideabi`, компонентами `rustfmt`, `clippy`.
- **Android SDK и NDK:** платформа `android-35`, Build-Tools `35.0.0`, NDK `27.2.12479018`.
- **JDK:** JDK 17 или JDK 21 (переменная `JAVA_HOME`).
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

# 3. Unit-тесты Android, Lint и сборка APK
.\android\gradlew.bat -p android testDebugUnitTest lintDebug assembleDebug assembleRelease

# 4. Аудит APK (ABI, 16 KB ELF/ZIP-выравнивание, без утечек секретов) и гигиена Git
python scripts\audit-apk.py android\app\build\outputs\apk\debug\app-debug.apk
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
- [docs/serverless-relay.md](docs/serverless-relay.md) — настройка персонального WSS Relay (Cloudflare Workers и Google Cloud Run).
- [CONTRIBUTING.md](CONTRIBUTING.md) и [SECURITY.md](SECURITY.md) — правила контрибуции и раскрытия уязвимостей.

## Лицензия

Проект распространяется по лицензии [Apache-2.0](LICENSE-APACHE).
