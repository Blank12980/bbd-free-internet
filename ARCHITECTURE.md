# BootFI · Системная архитектура

## Обзор

BootFI разделяет **интеграцию с платформой Android (Kotlin)** и **сетевое ядро (Rust)**. Kotlin отвечает за UI, жизненный цикл `VpnService`, ключи в `AndroidKeyStore`, отслеживание физических сетей, проверку релизов GitHub и определение владельца сокета (`ConnectivityManager.getConnectionOwnerUid()`, API 29+). Rust полностью владеет разбором пакетов, userspace-стеком TCP/IP, политикой маршрутизации, состоянием узлов и исходящими транспортами.

## Границы крейтов и модулей

| Модуль | Ответственность | Строго исключено |
| --- | --- | --- |
| `bootfi-model` | Схемы конфигураций (`SUPPORTED_SCHEMA_VERSION`, `ValidationCode::UnsupportedSchemaVersion`, `LocalCompatProfile`, `DnsFallbackMode`, `DnsBackupEndpoint`, `DnsRuntimeStatus`, `PreviewRouteRequest`/`PreviewRouteResponse`), `SecretBundle` (zeroize/redacted), `validate_profile()`, `DiagnosticSnapshot` | Сетевой I/O, сокеты, API Android |
| `bootfi-policy` | Единый приоритет политики `evaluate_policy()` (блокировки и `Unknown` UID до `AllowPrivateSubnets` LAN и запрет LAN-обхода для `MandatoryTunnel`), `RouteEngine` + `select_route_readonly()`, `preview_route_with_engine()`, `IngressStormSampler` | Async-рантайм, сырые пакеты |
| `bootfi-transport` | `SocketProtector`, `rustls` (кэш Conscrypt APEX, опциональный ALPN `http/1.1`), `IsolatedDnsCache` с жёсткими лимитами (2048 записей / 2 МиБ, TTL=0 не кэшируется) и `dns_fingerprint`, `LocalCompat` (Wave 1/Wave 2 DPI + SNI-классификация + Telegram WS/CfProxyPool), `blockcheck`-движок, SOCKS5, HTTP(S) `CONNECT`, `boringtun` WireGuard + AmneziaWG | Дескрипторы TUN, принятие политических решений |
| `bootfi-engine` | Парсер IPv4/IPv6 (с расширенными заголовками) и пересчёт checksum для WG NAT, `TunHandle`, `smoltcp` `TcpUserspaceStack`, цикл `BootfiSession` (`preview_route`, последовательный DNS failover `Strict` / `Balanced` / `MaxAvailability`, кэш DoH по `(net_gen, policy_ver, node_id, dns_fingerprint)` со сбросом на смене политики/сети, отбрасывание устаревшей эпохи `live_context_epoch`, `DnsRuntimeStatus`) | JNI-указатели, Android Context |
| `bootfi-jni` | Panic-безопасные (`catch_unwind`) точки входа JNI (включая `nativePreviewRoute`), `SessionRegistry` без удержания мьютекса на I/O, `NativeCallbacks`, `probe_node_async`, `nativeRunDiagnostics` и `nativeCancelDiagnostics` | Долгоживущее глобальное C-состояние |
| `bootfi-bench` | Контролируемые серверы (TCP/UDP/DNS/WG/SOCKS5/HTTP/blackhole), observers и E2E-набор S01–S13 | Продакшен-код Android |

## Плоскость данных (Data Plane)

```text
Приложения Android ──► VpnService TUN ──► UnixFdTun (dup FD, poll/pipe wakeup, rx+tx потоки)
                                              │
                                              ▼
                                Диспетчер пакетов BootfiSession
                           ┌──────────────────┼──────────────────┐
                           ▼                  ▼                  ▼
                  Блок / TCP RST /      DNS (:53 UDP/TCP)    WireGuard IP Tunnel
                    ICMP PTB           DnsRouter + DoH/DoT   boringtun + src/dst NAT + AllowedIPs
                                              │                  │
                                              │           Защищённый UDP-сокет
                                              ▼
                                   smoltcp TcpUserspaceStack / UDP NAT
                                              │
                           ┌──────────────────┼──────────────────┐
                           ▼                  ▼                  ▼
                     Direct / LocalCompat   SOCKS5         HTTP / HTTPS CONNECT
                           └──────────────────┴──────────────────┘
                                              │
                               VpnService.protect(fd) ДО connect()
```

### Критические инварианты

1. **Защита от петель маршрутизации:** каждый исходящий TCP/UDP сокет вызывает `protectSocket(fd)` **до** `connect()`/`bind()`. Пакет `org.bootfi.android` безусловно исключён из TUN и автоматически удаляется из импортируемых `AllowList`-профилей (`ProfileSanitizer.stripOwnPackage`).
2. **Приоритет политики и согласованность TUN (`evaluate_policy`, `BootfiVpnService`):** `evaluate_policy()` выполняется строго до проверки пропускной способности или качества: разрешённый IPv6, явные `Blocked`/`UnknownOwnerFailClosed` правила и несовместимый с `MandatoryTunnel`/`allow_direct=false` выход проверяются **до** исключения частных подсетей LAN. На уровне Android при наличии активного правила, требующего in-TUN проверки LAN (`ProfileConfig.requiresInTunLanEnforcement()`), глобальный `excludeRoute` для частных подсетей не устанавливается. Живой и dry-run предпросмотр маршрутов выполняется через единый read-only источник истины в Rust (`nativePreviewRoute` / `select_route_readonly`).
3. **Изоляция DNS, fallback-режимы и защита от rebinding (`IsolatedDnsCache`, `DnsFallbackMode`):** DNS (`:53` UDP и TCP) перехватывается в TUN и направляется через выбранный режим (`Strict` — только основной шифрованный резолвер; `Balanced` по умолчанию — только шифрованные резервы DoH без открытого UDP; `MaxAvailability` — разрешает UDP-фоллбэк только при явном согласии). Потенциально опасные `TlsCert` ошибки немедленно прерывают каскад без утечки запроса; кэш `DohWinnerCache` и `IsolatedDnsCache` разделён по `(NetworkGeneration, PolicyVersion, NodeId, dns_fingerprint)` с жёсткими лимитами памяти, пропуском записей с `TTL=0` и отбрасыванием устаревших эпох сети/политики (`live_context_epoch`).
9. **Явные локальные согласия и реестр исходящих обращений (`PrivacyConsentState`, `OutboundEndpointRegistry`, `GitHubUpdater`):** локальные согласия (`privacy_consents_v1`, не включаются в переносимый JSON профиля и не перезаписываются импортом) управляют добровольными фоновыми действиями (автопроверка обновлений, фоновый `AutoTune`, внешний `CF Proxy` посредник, память стратегий по сетям и срок хранения истории). При отключении `allowExternalCfProxyRelay` `ProfileSanitizer.applyConsentMask` маскирует `telegramCfProxyEnabled=false` только для runtime-политики сервиса без изменения сохранённого профиля, а отзыв фоновых проверок немедленно отменяет активный подбор без переключения `StrategyControlMode`. Модуль обновлений `GitHubUpdater` проверяет только HTTPS-хосты GitHub (`<= 5` валидируемых редиректов, жёсткие лимиты размера), поддерживает кооперативную отмену и сверяет `SHA-256`, `packageName`, `versionCode >= installed` и сертификат подписи APK перед запуском установщика.
4. **Горячее обновление политики и селективный отзыв:** `nativeUpdatePolicy` валидирует профиль до применения; несовместимые активные потоки закрываются через `sock.abort()` с генерацией TCP RST до удаления сокета; если изменились параметры TUN (`scope`, `MTU`, `allow_ipv6`, `lan_policy`), `BootfiVpnService` пересоздаёт интерфейс. Классификация изменений использует канонический хэш отсортированных пакетов (`TunSignatureHash` + `TunRebuildClassifier`), а жизненный цикл `BootfiVpnService` сериализован через `Channel<VpnCommand>` с явным владельцем дескрипторов `OwnedTunFd` (однократное закрытие оригинала и `dupFd` во всех ветках сбоя/остановки).
5. **Устойчивость и учёт сбоев:** одновременные ошибки в окне 2 с объединяются (`3 сбоя → 30 с → 300 с`), нейтральные события (`ClientCancelled`, `PolicyDenied`, `BaseNetworkLost`) не штрафуют узел, активный watchdog фиксирует blackhole (`≥16 KiB` без ответа 10 с), а при смене сети (`NotifyNetworkChange`) переподнимаются туннели и сбрасываются сокеты.
6. **Хранение профилей, секретов и подтверждённый откат (`ProfileRepository`, `ProfileCommandExecutor`, `SecretStore`, `ProfileApplyTracker`):**
   - Состояние профилей хранится в версионированном контейнере `ProfileContainerV2` с SHA-256 контрольной суммой и резервной копией (`prev`), записывается через временные staging-ключи с read-back проверкой и не делает немого сброса на заводской профиль при повреждении JSON/схемы (нечитаемая запись сохраняется, UI переводится в `ProfileLoadResult.NeedsRecovery` без автозапуска VPN).
   - Импорт/парсинг профилей использует строгий кодек `ProfileSchemaCodec` (`BootfiStrictJson` с запретом неизвестных полей и проверкой `schema_version`), а `BoundedDocumentIo` ограничивает размер, глубину JSON (`<= 16`), строгий UTF-8 и кооперативную отмену чтения из SAF.
   - Миграция встроенных пресетов выполняется через 3-стороннее слияние (`PresetMigrationEngine`): сохраняются пользовательские правила, Kill Switch, LAN, DNS и изменённые узлы, а конфликтные отличия выносятся в `PresetUpgradeProposal`.
   - Мутации профилей сериализованы в `ProfileCommandExecutor` с проверкой `expectedRevision`, журналом сбоев (`OperationJournalEntry`), ротацией неизменяемых `secretRef` при смене ключа и изоляцией импортируемых ссылок (`unbound_import_*`). `SecretStore` не удаляет записи при ошибках/блокировке `AndroidKeyStore`, проверяет запись повторной расшифровкой (`putSecretChecked`) и запрещает GC-очистку без полного успешного чтения контейнера и списка ключей. Безопасный `Undo` хранит только метаданные/ссылки без сырых секретов и работает в пределах короткого TTL.
   - `ProfileApplyTracker` разделяет `desired` / `applied` / `confirmed` ревизии и переводит профиль в `LastKnownGood` только после 60 с стабильной работы на актуальном поколении сети с подтверждённым полезным трафиком или работоспособным узлом; `PolicyStrictnessGuard` блокирует молчаливое ослабление ограничений при откате без явного подтверждения.
7. **Безопасная диагностика и обновление списков без побочных эффектов (`DiagnosticReportBuilder`, `CfProxyDomainUpdater`):**
   - Диагностические отчёты строятся по белому списку полей (`DiagnosticReportBuilder`: уровни `MINIMAL` / `STANDARD` / `EXTENDED`, без секретов, токенов, сырых имён доменов/приложений и настроек профиля) под ограничением `<= 64 KiB` и защитой от гонок (`DiagnosticExportCoordinator`); экспорт профиля строго отделён от диагностического отчёта.
   - Обновление списка доменов CF Proxy (`CfProxyDomainUpdater`) ограничивает редиректы проверенными хостами GitHub и загружает черновик `CfProxyRefreshDraft`, не изменяя активные узлы и настройки до явного подтверждения пользователя.
8. **Системные ограничения Android и автономная адаптация:** Always-on VPN и Lockdown (`isAlwaysOn`, `isLockdownEnabled`) отслеживаются сервисом; остановка под Lockdown запрашивает подтверждение; конфликт строгого Private DNS выводится явным баннером; единая проекция `BootfiSurfaceProjection` синхронизирует статус между главным экраном, приватным/публичным уведомлением (`VISIBILITY_PRIVATE` + санитизированный `setPublicVersion`) и плиткой Quick Settings. При смене физической сети (`BootfiVpnService` + `AutoTunePlanner` + `AdaptiveMtuPolicy`) сотовый TUN MTU автоматически ограничивается (`1280` при IPv6/NAT64 или `1360` на IPv4 LTE/5G, сохраняя `1420` для Wi-Fi), а в режиме `AUTONOMOUS` сервис мгновенно восстанавливает кэш известной сети или сбрасывает устаревшую стратегию в `AUTO` и в фоне запускает полный DPI-подбор с сохранением результата и публикацией `AutoTuneSnapshot`.
