# BootFI · Сборка, релизы и эксплуатация

## Модель распространения

BootFI распространяется **напрямую** через [GitHub Releases](https://github.com/Blank12980/bbd-free-internet/releases) (и совместим с F-Droid / IzzyOnDroid / ручной установкой APK) с типом сервиса `foregroundServiceType="systemExempted"` (`PROPERTY_SYSTEM_EXEMPTED_FGS_SUBTYPE="vpn"`) и отключённым блоком `dependenciesInfo`.

## Конвейер сборки и подписи

### 1. Нативные библиотеки (`libbootfi_jni.so`)

Релизная кросс-компиляция под `arm64-v8a`, `x86_64` и `armeabi-v7a` с помощью Android NDK `27.2.12479018`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-native-android.ps1
```

Профиль `[profile.release]` в [Cargo.toml](Cargo.toml) включает `opt-level = "z"`, `lto = true`, `codegen-units = 1` и `strip = "symbols"`, сохраняя раскрутку стека для `catch_unwind` в JNI. Все 3 Android-цели в [.cargo/config.toml](.cargo/config.toml) используют `--gc-sections`, `--icf=safe` и `--pack-dyn-relocs=android` (64-битные цели также линкуются с `-Wl,-z,max-page-size=16384`), а [android/app/build.gradle.kts](android/app/build.gradle.kts) ограничивает локали `resourceConfigurations` списком `en`/`ru`.

### 2. Подпись релизных APK и секреты GitHub

Ключи подписи **никогда не коммитятся в Git**.
- Локально при сборке `assembleStandardRelease` / `assembleResearchRelease` передаются `KEYSTORE_PATH`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD` (через переменные окружения или Gradle properties).
- В GitHub Actions (`.github/workflows/release.yml`) используются секреты репозитория:
  - `ANDROID_KEYSTORE_BASE64`
  - `ANDROID_KEYSTORE_PASSWORD`
  - `ANDROID_KEY_ALIAS`
  - `ANDROID_KEY_PASSWORD`
- Для автоматического деплоя воркера телеметрии (`.github/workflows/deploy-telemetry-worker.yml`) используются секреты:
  - `CLOUDFLARE_API_TOKEN`
  - `CLOUDFLARE_ACCOUNT_ID`

### 3. Обязательные предрелизные проверки

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace` и `cargo run -p bootfi-bench`
4. `node --test workers\telemetry-ingest\test\*.test.mjs` и `node --test workers\personal-gateway\test\*.test.mjs`
5. `python -B -m unittest discover -s scripts/tests -p "test_*.py" -v`
6. `.\android\gradlew.bat -p android testStandardDebugUnitTest testResearchDebugUnitTest lintStandardDebug lintResearchDebug assembleStandardDebug assembleStandardRelease assembleResearchRelease`
7. `python scripts\audit-apk.py --release android\app\build\outputs\apk\standard\release\app-standard-release.apk` (и `--unsigned-release` для неподписанной проверки в CI) — проверяет все 3 ABI, несжатый `STORED` и 16 KB выравнивание ZIP/ELF сегментов `PT_LOAD` (`0x4000`), отсутствие `.debug_*` секций, отсутствие дублей и ключей/секретов в APK, а также наличие подписи (без жёсткого лимита размера APK).
8. `apksigner verify --verbose android\app\build\outputs\apk\standard\release\app-standard-release.apk`
9. `python scripts\check-repo-hygiene.py` — чистота индекса Git.

## Автоматический выпуск релизов и обновления в приложении

- Отправка тега формата `v*` (например, `git tag -a v0.1.0 -m "Release v0.1.0" && git push origin v0.1.0`) запускает [.github/workflows/release.yml](.github/workflows/release.yml), который собирает, подписывает, проверяет, извлекает release notes для `v<X.Y.Z>` из `CHANGELOG.md` (`scripts/extract-release-notes.py`) и публикует:
  - `bootfi-<tag>-universal-release.apk` (flavor `standard`, `DEFAULT_TELEMETRY_ENABLED = false`)
  - `bootfi-<tag>-research-release.apk` (flavor `research`, `DEFAULT_TELEMETRY_ENABLED = true`)
  - `SHA256SUMS.txt`
- Встроенный модуль [GitHubUpdater.kt](android/app/src/main/java/org/bootfi/android/data/GitHubUpdater.kt) обращается к GitHub Releases API репозитория `Blank12980/bbd-free-internet` строго по HTTPS с белым списком хостов GitHub (`<= 5` проверяемых редиректов, лимиты размера JSON/checksums/APK), поддерживает кооперативную отмену и явные состояния `UpdateStatus`, проверяет `SHA-256` по `SHA256SUMS.txt` и совместимость `packageName` / `versionCode >= installed` / SHA-256 подписи APK (`ApkSignatureComparator`) до передачи в системный установщик через `FileProvider`.
- **Локальные согласия по умолчанию:** фоновая проверка релизов GitHub (`autoCheckUpdates = true`) и шифрованный резервный DoH (`DnsFallbackMode.BALANCED`) включены по умолчанию и управляются/отзываются независимо через `PrivacyCenterScreen` (`privacy_consents_v1`); фоновые DPI-пробы, внешний посредник CF Proxy, долгосрочная память сетей и анонимная телеметрия требуют отдельного opt-in.

## Конфигурация анонимной телеметрии и подпись манифеста (без хардкода)

- Сборка APK **не содержит** захардкоженного URL Cloudflare Worker телеметрии по умолчанию (`BuildConfig.TELEMETRY_ENDPOINT = ""`).
- По умолчанию `BuildConfig.TELEMETRY_MANIFEST_URL` указывает на публичный манифест в репозитории: `https://raw.githubusercontent.com/Blank12980/bbd-free-internet/main/docs/telemetry-config.json` (файл [docs/telemetry-config.json](docs/telemetry-config.json), схема `bootfi.telemetry-config/v1`). Манифест запрашивается только при включённом пользователем согласии на телеметрию (или явном обновлении в `DPI_LAB`), кэшируется `TelemetryManifestResolver` (лимит `32 KiB`, без редиректов) и обязательно проверяется по **Ed25519**-подписи (`ed25519:<128 hex>`) против `BuildConfig.TELEMETRY_MANIFEST_PUBKEYS`.
- **Генерация ключа, подпись и проверка манифеста (`bootfi-plugin-cli`):**
  ```powershell
  cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- keygen dev/keys/telemetry-manifest-ed25519
  cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- sign-manifest dev/keys/telemetry-manifest-ed25519.pkcs8 docs/telemetry-config.json
  cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- verify-manifest docs/telemetry-config.json <pub_hex_64>
  ```
  Приватный ключ `dev/keys/telemetry-manifest-ed25519.pkcs8` **никогда не коммитится в Git** (храните резервную копию вне репозитория). Публичный ключ проекта по умолчанию закреплён в `android/app/build.gradle.kts` (`fcca47efb1d7ba0322e07032beed1f632dfe4cb9096bd985b73b823913eb9dc3`).
- Опционально при сборке / в GitHub Actions можно переопределить:
  - `TELEMETRY_MANIFEST_URL` — альтернативный HTTPS URL публичного JSON-манифеста схемы `bootfi.telemetry-config/v1` (`default_ingest_worker`, `backup_workers`, `updated_at`, `min_app_version`, `signature`).
  - `TELEMETRY_MANIFEST_PUBKEYS` — CSV-список 64-hex Ed25519 публичных ключей (GitHub variable `vars.TELEMETRY_MANIFEST_PUBKEYS`; при пустом значении используется встроенный ключ из `build.gradle.kts`).
  - `TELEMETRY_ENDPOINT` — прямой override HTTPS ingest URL (используется, только если не заданы пользовательский URL и манифест).
- Пользователь также может указать собственный URL манифеста или личный Cloudflare Worker (`CF Worker → R2`) в секции `DPI_LAB` (`Система → Сеть`) или в `Центре приватности`. При отзыве согласия очередь событий очищается немедленно.

### Развёртывание Cloudflare Worker телеметрии (ручной шаг)

- В `workers/telemetry-ingest/` добавлены защита от злоупотреблений (`INGEST_RATE_LIMITER`, заголовок `X-BootFI-PoW` v1 с `POW_REQUIRED = "true"` / `POW_MIN_BITS = "14"`, детекция спама и дрейфа меток времени) и SQLite Durable Object **`TelemetryAggregatorDO`** (атомарный `/guard` анти-реплея/квот, агрегация `v2` и отложенный сброс `meta/coverage_v2.json` по `alarm()`).
- Для запуска в production требуется ручной деплой через Wrangler (из корня `workers/telemetry-ingest/` с миграцией `v1` SQLite DO); локальный релиз `v1.7.0` **не** деплоит воркер автоматически:
  ```powershell
  npx wrangler deploy --config workers/telemetry-ingest/wrangler.toml
  ```
- **Личный универсальный воркер (`workers/personal-gateway/`):** основной способ — **автодеплой прямо из приложения BootFI** (`CloudflareApiProvisioner`, 7 стадий, встроенные ES-модули в `android/app/src/main/assets/personal_gateway/`, бесплатный KV вместо R2 для E2EE-синхронизации и нулевое хранение API-токена; паритет файлов с `workers/personal-gateway/src/` проверяется тестом `PersonalGatewayAssetSyncTests` в `scripts/tests/test_scripts.py`). Альтернативные способы — кнопка `Deploy to Cloudflare` (GitHub) или Wrangler CLI (`cd workers/personal-gateway && npx wrangler secret put RELAY_TOKEN && npx wrangler deploy`), позволяющие дополнительно подключить R2, Cron и Realtime TURN (`CF_TURN_TOKEN_ID` / `CF_TURN_API_TOKEN`). Подробности — в [workers/personal-gateway/README.md](workers/personal-gateway/README.md).

## Откат и восстановление

- `ProfileRepository` хранит профили в версионированном контейнере `ProfileContainerV2` с SHA-256 контрольной суммой, резервной копией и снимками подтверждённых ревизий по каждому профилю (`lastKnownGoodByProfileId`). Подтверждённый снимок (`LastKnownGood`) записывается `ProfileApplyTracker` только после 60 с стабильной работы на текущем поколении сети с подтверждённым трафиком или живым узлом.
- Откат к подтверждённому снимку в разделе **Система → Профили** проходит проверку `PolicyStrictnessGuard`: при ослаблении правил безопасности/приватности требуется явное подтверждение пользователя.
- При повреждении контейнера, неподдерживаемой `schema_version` или блокировке `AndroidKeyStore` приложение **не удаляет** исходный профиль и секреты и не запускает VPN на заводском профиле, а переводит пользователя на `RecoveryScreen` с выбором восстановления из доступной копии, создания отдельного профиля или оставления VPN выключенным. `SecretStore` пропускает очистку неиспользуемых ключей до полного успешного чтения контейнера и списка Keystore.
- Обновляйте APK и входящие в него библиотеки JNI из одной сборки. После обновления сохранённые результаты без совместимого отпечатка `tuning_context` потребуют повторной проверки. Сбрасывать пользовательский профиль не требуется. При откате устанавливайте предыдущий совместимый комплект приложения и JNI.
- Временные адаптации `AutoTune` (`AutoTuneRuntimeOverlay` через `EffectiveConfigurationResolver`) применяются только в памяти активного сервиса и не изменяют сохранённый `UserProfile` или снимок `LastKnownGood` до явного сохранения пользователем; локальная память сетей (`network_knowledge_v2`) и история качества (`quality_history_v1`) управляются, ограничиваются и очищаются независимо от профиля.
