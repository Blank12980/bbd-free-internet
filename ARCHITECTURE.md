# BootFI · Системная архитектура

## Обзор

BootFI разделяет **интеграцию с платформой Android (Kotlin)** и **сетевое ядро (Rust)**. Kotlin отвечает за UI, жизненный цикл `VpnService`, ключи в `AndroidKeyStore`, отслеживание физических сетей, проверку релизов GitHub и определение владельца сокета (`ConnectivityManager.getConnectionOwnerUid()`, API 29+). Rust полностью владеет разбором пакетов, userspace-стеком TCP/IP, политикой маршрутизации, состоянием узлов и исходящими транспортами.

## Границы крейтов и модулей

| Модуль | Ответственность | Строго исключено |
| --- | --- | --- |
| `bootfi-model` | Схемы конфигураций, `SecretBundle` (zeroize/redacted), `validate_profile()`, `DiagnosticSnapshot` | Сетевой I/O, сокеты, API Android |
| `bootfi-policy` | Чистая функция `evaluate_policy()`, `RouteEngine` (cooldown, коалесцирование, blackhole, 2-оконный гистерезис), `IngressStormSampler` | Async-рантайм, сырые пакеты |
| `bootfi-transport` | `SocketProtector`, `rustls` (кэш Conscrypt APEX), `LocalCompat` (SNI-split / `tlsrec` / QUIC v2), SOCKS5, HTTP(S) `CONNECT`, `boringtun` WireGuard, DoT/DoH/UDP/TCP DNS + кэш с rebinding-защитой | Дескрипторы TUN, принятие политических решений |
| `bootfi-engine` | Парсер IPv4/IPv6 (с расширенными заголовками) и пересчёт checksum для WG NAT, `TunHandle` (`UnixFdTun` + `ChannelTunEndpoint`), `smoltcp` `TcpUserspaceStack`, цикл `BootfiSession` | JNI-указатели, Android Context |
| `bootfi-jni` | Panic-безопасные (`catch_unwind`) точки входа JNI, `SessionRegistry` без удержания мьютекса на I/O, `NativeCallbacks`, реальный `probe_node_async` | Долгоживущее глобальное C-состояние |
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
4. **Горячее обновление политики и селективный отзыв:** `nativeUpdatePolicy` валидирует профиль до применения; несовместимые активные потоки закрываются через `sock.abort()` с генерацией TCP RST до удаления сокета; если изменились параметры TUN (`scope`, `MTU`, `allow_ipv6`, `lan_policy`), `BootfiVpnService` пересоздаёт интерфейс.
5. **Устойчивость и учёт сбоев:** одновременные ошибки в окне 2 с объединяются (`3 сбоя → 30 с → 300 с`), нейтральные события (`ClientCancelled`, `PolicyDenied`, `BaseNetworkLost`) не штрафуют узел, активный watchdog фиксирует blackhole (`≥16 KiB` без ответа 10 с), а при смене сети (`NotifyNetworkChange`) переподнимаются туннели и сбрасываются сокеты.
6. **Системные ограничения Android:** Always-on VPN и Lockdown (`isAlwaysOn`, `isLockdownEnabled`) отслеживаются сервисом; остановка под Lockdown запрашивает подтверждение; конфликт строгого Private DNS выводится явным баннером.
