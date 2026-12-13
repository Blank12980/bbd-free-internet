# BootFI · Системная архитектура

## Обзор

BootFI разделяет **интеграцию с платформой Android (Kotlin)** и **сетевое ядро (Rust)**. Kotlin отвечает за UI, жизненный цикл `VpnService`, ключи в `AndroidKeyStore`, отслеживание физических сетей, проверку релизов GitHub и определение владельца сокета (`ConnectivityManager.getConnectionOwnerUid()`, API 29+). Rust полностью владеет разбором пакетов, userspace-стеком TCP/IP, политикой маршрутизации, состоянием узлов и исходящими транспортами.

## Границы крейтов и модулей

| Модуль | Ответственность | Строго исключено |
| --- | --- | --- |
| `bootfi-model` | Схемы конфигураций (`SUPPORTED_SCHEMA_VERSION`, `ValidationCode::UnsupportedSchemaVersion`, `LocalCompatProfile`: `tcp_mss`, `sni_strategy_map`, `telegram_dc_ips`, `telegram_ws_relay_url`, `telegram_cf_proxy_enabled`, `telegram_cf_proxy_ws80`, `telegram_cf_proxy_domains`, 26 вариантов `TcpDesyncMode`), `SecretBundle` (zeroize/redacted), `validate_profile()`, `DiagnosticSnapshot`, `AvailabilityDiagRequest`/`Report` (`recommended_category_modes`, `recommended_telegram_dc_ips`), `DiagProgressEvent`, `NodeServiceCheck` | Сетевой I/O, сокеты, API Android |
| `bootfi-policy` | Чистая функция `evaluate_policy()`, `RouteEngine` (cooldown, коалесцирование, blackhole, 2-оконный гистерезис), `IngressStormSampler` | Async-рантайм, сырые пакеты |
| `bootfi-transport` | `SocketProtector`, `rustls` (кэш Conscrypt APEX, опциональный ALPN `http/1.1`), `LocalCompat` (**2-волновой портфель DPI**: Wave 1 из 9 техник, включая `Split1OobSni`, `Split1DisorderSni`, `Disorder1TlsRecSni`, и Wave 2 из 14 гибридных/авторских и нерутовых fake-TTL стратегий через `memfd_create` + `sendfile` + `IP_TTL` + `pwrite` с рандомизированным TLS 1.3 decoy `ya.ru`: `HostFakeSplit`, `FakeTtl3TlsRecOob`, `MultiDisorderSni`, `WinClampMssDisorder`, `FakeTtlTlsRec`, `FakeTtlOob`, `OobPos1`, `HybridTlsRecOob`, `HybridMssOob`, `HybridDisorderTlsRec`, `OobMultiSplit`, `Ttl2DisorderMss`, `Ttl3DisorderOob`, `TlsRecVerFuzz`, `SniMicroLadder`, `HybridWinClampOob`, отложенное восстановление `TCP_WINDOW_CLAMP` через 6 КБ, SNI-классификация + `sni_strategy_map`, HTTP `Host` 3-way split/mix, `block_quic_443`, STUN/Discord UDP), DoH-first `resolve_target_ip`, параллельный `blockcheck`-движок (`diagnostics.rs`, 36 слотов, лимит `14с`/`24с`, стриминг `DiagProgressEvent`, отмена `nativeCancelDiagnostics`), Telegram MTProto-over-WebSocket (каскад `Direct WS -> Custom Relay -> CfProxyPool (WS/80 + Split-SNI WSS/443)` со строгой проверкой RFC 6455 `Sec-WebSocket-Accept`, кэшем маршрутов `WsRouteWinner` + `direct_blocked`, расширенной таблицей DC1–DC5/DC203 и параллельной предпроверкой TCP-443), SOCKS5, HTTP(S) `CONNECT`, `boringtun` WireGuard + AmneziaWG (`Jc/Jmin/Jmax/S1/S2/H1–H4`) | Дескрипторы TUN, принятие политических решений |
| `bootfi-engine` | Парсер IPv4/IPv6 (с расширенными заголовками) и пересчёт checksum для WG NAT, `TunHandle` (`UnixFdTun` + `ChannelTunEndpoint`), `smoltcp` `TcpUserspaceStack` (буферы каналов 64 фрейма) + событийное пробуждение `Notify`, цикл `BootfiSession` (TUN `198.18.0.1/30`, DNS `198.18.0.2`, подавление `AAAA` при `prefer_ipv4`) | JNI-указатели, Android Context |
| `bootfi-jni` | Panic-безопасные (`catch_unwind`) точки входа JNI, `SessionRegistry` без удержания мьютекса на I/O, `NativeCallbacks` (`diag_progress` события), `probe_node_async` с реальной проверкой сервисов `LocalCompat` (`NodeServiceCheck` для YouTube/Telegram WS/Discord/WhatsApp), `nativeRunDiagnostics` и `nativeCancelDiagnostics` | Долгоживущее глобальное C-состояние |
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
2. **Приоритет политики:** `evaluate_policy()` всегда выполняется до проверки пропускной способности или качества. Явные блокировки, `Unknown` UID, запрещённый IPv6, закрытые подсети LAN и неразрешённый Captive Portal блокируются fail-closed. `MandatoryTunnel` исключает прокси и прямой выход независимо от RTT.
3. **Изоляция DNS и защита от rebinding:** DNS (`:53` UDP и TCP) перехватывается в TUN и направляется строго через разрешённый узел (включая туннелирование DoH/DoT поверх HTTP/HTTPS/SOCKS5 и UDP `:53` внутри WireGuard). Кэш разделён по `(NetworkGeneration, PolicyVersion, NodeId, qname, qtype)` и отклоняет частные/LAN ответы для публичных доменов при `LanPolicy::Block`.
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
