# Плагины Rust в BootFI (ABI v1)

BootFI поддерживает гибридную систему расширений на Rust под единым реестром `PluginRegistry`:

1. **Динамические плагины Rust → WASM (`.bfplug`)**: компилируются в переносимый `wasm32-unknown-unknown` байткод, упаковываются в формат `bootfi.plugin/v1` и исполняются в изолированной песочнице `wasmi` (интерпретатор без W^X/JIT, совместимо с Android 10–15 и 16 KB ELF page alignment).
2. **Встроенные (compile-time) нативные Rust-плагины**: реализуют трейт `BootfiPlugin` (`bootfi-plugin-api`) либо оборачиваются через `NativePluginAdapter<T: GuestPlugin>` (`bootfi-plugin-sdk`) и регистрируются прямо в `PluginRegistry` без накладных расходов WASM.

## Архитектура и крейты

| Крейт | Назначение |
| --- | --- |
| `core/bootfi-plugin-api` | Контракт ABI v1 (`PLUGIN_ABI_VERSION = 1`, `PLUGIN_BUNDLE_FORMAT = "bootfi.plugin/v1"`), 19 `PluginCapability`, 11 `PluginHookKind`, манифест, валидаторы, канонический JSON, wire DTO и трейт `BootfiPlugin`. |
| `core/bootfi-plugin-sdk` | SDK для авторов плагинов: трейт `GuestPlugin`, фасад `Host`, RAII-сокеты `HostStreamSocket`/`HostUdpSocket`, адаптер `NativePluginAdapter<T>`, макрос экспорта `export_bootfi_plugin!` (аллокации через `bf_alloc`/`bf_dealloc`). |
| `core/bootfi-plugin-host` | Хост-рантайм: Ed25519 проверка подписи, статический инспектор WASM-импортов/экспортов, песочница `wasmi` с лимитами памяти/fuel/таймаутов, `PluginRegistry`, неблокирующий диспетчер событий `mpsc::channel(64)` и CLI `bootfi-plugin-cli`. |
| `examples/plugins/xor-obfs-plugin` | Эталонный плагин: `StreamTransform`, `PacketFilter`, `TransportTcp`, `DiagnosticProbe`. |
| `examples/plugins/smart-route-plugin` | Эталонный плагин: `StrategyProvider`, `PolicyHook`, `DnsHook`, `AutoTuneAdvisor`, `SubscriptionParser`, `EventObserver`. |

## Поверхности расширения (11 хуков)

| Хук | Категория | Ограничения безопасности хоста |
| --- | --- | --- |
| `transport_tcp` | Транспорт (`NodeKind::Plugin`) | `protect(fd)` для всех исходящих сокетов, проверка `network_scope` и защита от SSRF. |
| `transport_udp` | Транспорт (`NodeKind::Plugin`) | Аналогично TCP; ограниченный пул сокетов `max_concurrent_sockets`. |
| `stream_transform` | Обфускация потока | Работает поверх открытого соединения; таймауты и fuel-лимит на каждый вызов. |
| `packet_filter` | Фильтр UDP-пакетов | Изолированные байтовые буферы; ошибка плагина не роняет сессию. |
| `strategy_provider` | Стратегии DPI | Возвращаемый `v1:<hex>` строго проверяется `StrategyIr::from_canonical_str` и `validate_strategy_ir(..., RuntimeCaps::ANDROID_NON_ROOT, ...)`. |
| `policy_hook` | Политика маршрутизации | **Строго подчинён инвариантам ядра**: может сузить выбор или заблокировать (`plugin_blocked`), но никогда не снимает `Kill Switch` или системный блок и не подставляет неразрешённый узел. |
| `dns_hook` | DNS (`resolve_dns` + `filter_dns_response`) | Проверка RFC 1035 заголовка (`QDCOUNT == 1`, `(qname, qtype)`, `QR=1`, размер `12..=4096`) и анти-rebinding фильтрация; `HOST_DNS_RESOLVE` проверяет host/IP scope без жёсткой привязки к порту `443`; DoH rewrite допускается только на публичный `https://` (`is_valid_public_https_url`). |
| `diagnostic_probe` | Диагностика | Объединяется с отчётом диагностики без права раскрытия секретов; подключён через `DiagnosticSession` → `nativeRunDiagnosticsWithPlugins`. |
| `auto_tune_advisor` | Подсказки Auto-Tune | Используется как рекомендация; вызывается через `nativeRunDiagnosticsWithPlugins`, финальный выбор валидируется движком (с проверкой `StrategyIr`). |
| `subscription_parser` | Парсер подписок | Песочница `DenyAllPluginNetBridge`, ограничение `max_entries`, санитизация результатов перед импортом; вызывается из `MainViewModel.importNodeFromText`. |
| `event_observer` | Наблюдатель событий | Только чтение; очередь `mpsc::channel(64)` с `try_send`, никогда не блокирует data-plane. |

## Возможности (Capabilities)

Каждый WASM-импорт из пространства `bootfi_host` проверяется на соответствие объявленным `capabilities` в манифесте при статической инспекции и во время исполнения. Всего определено 19 `PluginCapability`: права на каждый из 11 хуков, а также `net_tcp`, `net_udp`, `net_tls`, `dns_resolve`, `crypto_random`, `kv_state`, `clock`, `log`.

## Модель доверия и безопасности

- **Fail-closed по умолчанию**: в Android все плагины выключены до явного согласия `PrivacyConsentState.allowRustPlugins = true` в Центре приватности (и отключаются в `ProfileSanitizer.applyConsentMask` при отзыве согласия). Флаг `NodeKind::Plugin.is_encrypted_tunnel` сбрасывается при импорте профиля и учитывается ядром как защищённый туннель только при наличии доверенной Ed25519-подписи (`PluginRegistry::is_trusted_signed` / `nativeValidateConfigWithTrustedPlugins`).
- **Ed25519 подпись**: подпись покрывает доменно-разделённый дайджест:
  ```text
  SHA-256(b"bootfi-plugin-v1\0" || SHA-256(canonical_manifest_json) || SHA-256(wasm_bytes))
  ```
  Это защищает от подмены как байткода, так и манифеста (`capabilities`, `network_scope`, лимитов).
- **Dev-режим неподписанных пакетов**: отдельный флаг `allowUnsignedLocalPlugins = false`, доступный только при включённом `allowRustPlugins`. Каждый локальный неподписанный `.bfplug` закрепляется по авторитетному SHA-256 дайджесту, возвращаемому `inspect_plugin_bundle`. Полностью очищается при «Отозвать все согласия».
- **Изоляция секретов и путей**: секреты хранятся в Android Keystore (`EncryptedSecretBackend`) по непрозрачным ссылкам `secret_refs`; при импорте профиля ссылки изолируются. Идентификаторы плагинов проходят проверку `^[a-z0-9][a-z0-9._-]{1,63}$` и защиту от path traversal, размер `.bfplug` ограничен `6 MiB`.

## Сборка и упаковка (`wasm32-unknown-unknown` + `bootfi-plugin-cli`)

1. Установите WASM-таргет:
   ```powershell
   rustup target add wasm32-unknown-unknown
   ```
2. Соберите и (опционально) подпишите эталонные плагины:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\build-example-plugins.ps1 -Sign
   ```
3. Команды `bootfi-plugin-cli`:
   ```powershell
   # Генерация пары ключей Ed25519 (PKCS#8 + 64-hex публичный ключ)
   cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- keygen `
     --priv dev\plugin-keys\plugin.pkcs8 `
     --pub dev\plugin-keys\plugin.pub.hex

   # Упаковка и подпись .bfplug
   cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- pack `
     --manifest examples\plugins\xor-obfs-plugin\manifest.json `
     --wasm target\wasm32-unknown-unknown\release\xor_obfs_plugin.wasm `
     --key dev\plugin-keys\plugin.pkcs8 `
     --out dev\xor-obfs.bfplug

   # Статическая инспекция и верификация подписи
   cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- inspect --bundle dev\xor-obfs.bfplug --pub-hex <64-hex>
   cargo run -p bootfi-plugin-host --bin bootfi-plugin-cli -- verify --bundle dev\xor-obfs.bfplug --pub-hex <64-hex>
   ```

## Управление в Android

- **Система → Плагины Rust**: импорт `.bfplug` через SAF, управление доверенными ключами Ed25519, включение/выключение, удаление, проверка (`Probe`), динамическая форма настроек из `config_schema` (плюс режим сырого JSON), маскированные `secret_refs`, выбор хуков/приоритета/доменов/узлов и создание узла `NodeKind::Plugin`.
- **Подключения**: тип узла `Plugin` доступен в фильтре, списке, редакторе и маппинге всех слотов `secret_refs` (включая `token` и дополнительные поля `secret_ref` из `config_schema`).
- **Центр приватности**: согласие `Плагины Rust/WASM (.bfplug)` (10-й модуль опциональных согласий) и вложенный dev-переключатель неподписанных локальных пакетов; отзыв всех согласий выключает оба флага и очищает закреплённые dev SHA-256 хеши.

## Быстрый старт автора плагина

```rust
use bootfi_plugin_sdk::{export_bootfi_plugin, GuestPlugin, PluginManifest};

#[derive(Default)]
pub struct MyPlugin;

impl GuestPlugin for MyPlugin {
    fn manifest(&self) -> PluginManifest { /* ... */ todo!() }
}

export_bootfi_plugin!(MyPlugin);
```

Нативный адаптер для unit/integration-тестов и статической линковки:

```rust
use bootfi_plugin_host::PluginRegistry;
use bootfi_plugin_sdk::NativePluginAdapter;
use std::sync::Arc;

let registry = PluginRegistry::new();
registry.register_native(Arc::new(NativePluginAdapter::new(MyPlugin::default())));
```
