# BootFI · Технический паспорт репозитория

## Стек и версии окружения

| Слой | Технологии и версии | Примечания |
| --- | --- | --- |
| Rust-ядро | Rust (edition 2021, MSRV `1.82`, проверено `1.96.0`) | `tokio 1.x`, `smoltcp 0.12`, `boringtun 0.7`, `rustls 0.23` (`ring`), `quinn 0.11`, `h3 0.0.9`, `h3-quinn 0.0.12`, `wasmi 0.42`, `jni 0.21` |
| Android-приложение | Kotlin `2.1.0`, Jetpack Compose (BOM `2024.10.01`), Material 3 | `org.bootfi.android`, `minSdk 29`, `targetSdk 35`, `compileSdk 35`; локальные JVM/UI-тесты: Robolectric `4.14.1` + Compose `ui-test-junit4` (`isIncludeAndroidResources = true`) |
| Инструменты сборки | Cargo workspace, Gradle `8.13`, AGP `8.7.3`, NDK `27.2.12479018` | Требуется JDK 17/21 (`JAVA_HOME`) |
| Целевые ABI | `arm64-v8a`, `x86_64`, `armeabi-v7a` | 64-битные цели линкуются с `-Wl,-z,max-page-size=16384` (страницы 16 KB) |
| Product flavors | `standard` (`org.bootfi.android`, `DEFAULT_TELEMETRY_ENABLED = false`), `research` (`org.bootfi.android.research`, `DEFAULT_TELEMETRY_ENABLED = true`) | Два канала сборки для GitHub Releases / F-Droid и Research telemetry v2 |
| Упаковка и FGS | `useLegacyPackaging = false`, `systemExempted` FGS | Прямая публикация (GitHub Releases / sideload / F-Droid), `dependenciesInfo` отключён |
| Лицензия | `Apache-2.0` | Контроль через `deny.toml` (запрет GPL/LGPL/AGPL) |

## Карта директорий

```text
.
├── Cargo.toml                  # Cargo workspace, профиль release (strip + thin LTO) и clippy lints
├── deny.toml                   # Политика лицензий, источников и CVE-проверок
├── .cargo/config.toml          # Линкер-флаги 16 KB ELF для 64-битных Android-целей
├── .github/workflows/
│   ├── ci.yml                  # Непрерывная интеграция (гигиена, Rust, NDK, Debug/Release R8, аудит)
│   ├── nightly-search.yml      # Ночной прогон 49 стратегий, dpi_lab_suite, Linux netns DPI и holdout Nano vs Bayesian
│   └── release.yml             # Сборка подписанного APK и публикация GitHub Release по тегу v*
├── core/
│   ├── bootfi-plugin-api/      # Контракт плагинов ABI v1 (`bootfi.plugin/v1`), манифест, 19 capabilities, 11 хуков, `BootfiPlugin`
│   ├── bootfi-plugin-sdk/      # SDK авторов плагинов: `GuestPlugin`, `Host`, RAII-сокеты, `NativePluginAdapter`, `export_bootfi_plugin!`
│   ├── bootfi-plugin-host/     # Песочница `wasmi`, Ed25519 верификация, `PluginRegistry`, неблокирующий observer и CLI `bootfi-plugin-cli`
│   ├── bootfi-model/           # Схемы конфигурации, SecretBundle (zeroize), validate_profile, метрики
│   ├── bootfi-policy/          # Оценка политики, RouteEngine, коалесцирование, blackhole, 2-оконный гистерезис
│   ├── bootfi-transport/       # Защита сокетов, Conscrypt TLS, local compat (UCB1 MAB), SOCKS5, HTTP(S), WSS/XHTTP/XDRIVE, VLESS/REALITY, Hysteria2, WARP/MASQUE H3, TrustTunnel, AnyTLS, TURN, WebRTC SFU, WebTunnel, W.A.T.E.R. WASM, WireGuard/AWG, DNS-туннель, bootstrap, `plugin_bridge`
│   ├── bootfi-engine/          # Парсер IP/L4, NAT и контрольные суммы, TunHandle, smoltcp, BootfiSession, `plugin_hooks`
│   ├── bootfi-jni/             # JNI-мост с catch_unwind (`libbootfi_jni.so`), probing узлов, `nativeRegisterWarpAccount`, `nativeVerifySignedBootstrap`, `native*Plugin*`
│   └── bootfi-bench/           # Изолированные стенд-серверы, observers, матрица S01–S13, DPI-лаборатория `dpi_lab` и `plugin_suite`
├── examples/plugins/
│   ├── xor-obfs-plugin/        # Эталонный плагин (`StreamTransform`, `PacketFilter`, `TransportTcp`, `DiagnosticProbe`)
│   └── smart-route-plugin/     # Эталонный плагин (`StrategyProvider`, `PolicyHook`, `DnsHook`, `AutoTuneAdvisor`, `SubscriptionParser`, `EventObserver`)
├── android/
│   ├── build.gradle.kts        # Корневая конфигурация Gradle
│   └── app/src/main/
│       ├── assets/personal_gateway/ # Точная копия ES-модулей `workers/personal-gateway/src/*.js` для автодеплоя (проверяется тестом паритета в `scripts/tests/test_scripts.py`)
│       └── java/org/bootfi/android/
│           ├── nativebridge/   # `NativeEngine`, `NativeCallbacks`
│           ├── model/          # `@Serializable` DTO и парсеры статусов ядра
│           ├── data/           # `SecretStore` (AndroidKeyStore), `ProfileRepository`, `EffectiveConfigurationResolver`, `NetworkKnowledgeStore`, `QualityHistoryStore`, `ConfigParsers`, `GitHubUpdater`, `SignedBootstrapVerifier`, `UrNetworkBridge`, `CloudflareApiProvisioner`
│           ├── service/        # `BootfiVpnService`, `AutoTuneScheduler`, `AutoTuneHealth`, `AutoTuneProbe`, `AutoTunePlanner`, `NetworkMonitor`, `BootfiQuickTileService`, `BootfiBootReceiver`, `UnifiedPushReceiver`
│           └── ui/             # Тема (4 режима + WCAG solver), компоненты (`ServiceDetailSheet`, `AppearanceSheet`, `CloudflareAutoDeploySheet`), `MainViewModel`, `MainActivity`, Compose-экраны (`HomeScreen`, `PrivacyCenterScreen`, `SystemScreen`, `DeveloperSection` и др.)
├── workers/
│   ├── personal-gateway/       # Универсальный личный CF Worker (SQLite DO `GatewaySessionDO`, 8 ролей, zero npm deps, `node --test`)
│   └── telemetry-ingest/       # Cloudflare Worker телеметрии v2 (`TelemetryAggregatorDO`, ASN priors `/v2/priors`, `/v2/bootstrap`)
└── scripts/
    ├── build-native-android.ps1
    ├── audit-apk.py
    └── check-repo-hygiene.py
```

## Точки входа

- **Android UI:** `org.bootfi.android.ui.MainActivity`
- **VPN-сервис:** `org.bootfi.android.service.BootfiVpnService`
- **Плитка быстрых настроек:** `org.bootfi.android.service.BootfiQuickTileService`
- **JNI-мост:** `org.bootfi.android.nativebridge.NativeEngine` → `core/bootfi-jni/src/lib.rs`
- **Цикл сессии ядра:** `bootfi_engine::BootfiSession::start`

## Канонические команды

### Проверки Rust

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p bootfi-bench --test validation_suite
cargo test -p bootfi-bench --test dpi_lab_suite
cargo run -p bootfi-bench
```

### Сборка нативных библиотек Android (`libbootfi_jni.so`)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-native-android.ps1
```

### Android Unit-тесты, Lint, сборка APK и аудит

Убедитесь, что `JAVA_HOME` указывает на JDK 17/21, а `ANDROID_HOME` — на Android SDK:

```powershell
.\android\gradlew.bat -p android testStandardDebugUnitTest testResearchDebugUnitTest lintStandardDebug lintResearchDebug assembleStandardDebug assembleStandardRelease assembleResearchRelease
python scripts\audit-apk.py android\app\build\outputs\apk\standard\debug\app-standard-debug.apk
python scripts\audit-apk.py --release android\app\build\outputs\apk\standard\release\app-standard-release.apk
python scripts\audit-apk.py --unsigned-release android\app\build\outputs\apk\standard\release\app-standard-release-unsigned.apk
python scripts\check-repo-hygiene.py
```

### Cloudflare Workers и тесты скриптов

```powershell
node --test workers\personal-gateway\test\gateway.test.mjs
node --test workers\telemetry-ingest\test\ingest.test.mjs workers\telemetry-ingest\test\hardening.test.mjs workers\telemetry-ingest\test\priors.test.mjs
python -B -m unittest discover -s scripts/tests -p "test_*.py" -v
```

### Инструментальные тесты на эмуляторе (API 37, 16 KB page-size)

```powershell
.\android\gradlew.bat -p android connectedStandardDebugAndroidTest
```

### Выборочные проверки автоподбора

```powershell
cargo test -p bootfi-transport diagnostics::tests
cargo test -p bootfi-transport --test adaptive
cargo test -p bootfi-transport quic_probe
cargo test -p bootfi-transport masque
cargo test -p bootfi-transport gateway
cargo test -p bootfi-transport dns::bindings
.\android\gradlew.bat -p android :app:testStandardDebugUnitTest --tests "*AutoTune*" --tests "*mobileDesyncModes*"
```

В `connectedStandardDebugAndroidTest` тест `AutoTuneControlsTest` проверяет адресный повтор, паузу, возобновление и ограничение сервера на главном экране. В набор также входит `AutoTuneNativeTest`. Тест передаёт запрос через JNI и отклоняет защиту сокетов до подключения, чтобы проверить сценарий недоступности сети без зависимости от внешних сервисов.

## Соглашения по разработке

- **Запрет тихого обхода проверок:** workspace Clippy запрещает `unwrap_used` и `expect_used`; Android Lint работает с `abortOnError = true`; R8 включён для `release`.
- **Единое владение файловым дескриптором:** Kotlin дублирует `ParcelFileDescriptor` через `dup().detachFd()` для Rust; Rust закрывает дубликат только после завершения потоков чтения и записи; исходный дескриптор закрывается в Kotlin при остановке.
- **Изоляция секретов:** все приватные ключи и пароли шифруются в `AndroidKeyStore` (`SecretStore`) и передаются только во временном `SecretBundle`, никогда не попадая в экспортируемые профили и диагностику.
