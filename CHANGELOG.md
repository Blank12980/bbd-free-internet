# История изменений (Changelog)

Все заметные изменения проекта **BootFI** фиксируются в этом файле. Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), нумерация версий следует [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-12

### Добавлено

- **Rust-ядро (`core/`):** крейты `bootfi-model`, `bootfi-policy`, `bootfi-transport`, `bootfi-engine`, `bootfi-jni` и `bootfi-bench` под двойной лицензией `MIT OR Apache-2.0`.
- **Политики и маршрутизация:** строгий Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`), fail-closed проверка неизвестных UID, двух-оконный гистерезис, коалесцирование сбоев, активный watchdog blackhole, временный обход Captive Portal с автоматическим истечением срока и логарифмический семплер событий.
- **Транспорты и плоскость данных:** защита исходящих сокетов (`VpnService.protect()`), IP-туннель WireGuard (`boringtun`) с NAT и проверкой `AllowedIPs`, userspace TCP-стек (`smoltcp`), SOCKS5 (`CONNECT` + `UDP ASSOCIATE` с ATYP `0x03`), HTTP/HTTPS `CONNECT` (включая fallback на классические кривые TLS), локальная совместимость (SNI-разбиение `tlsrec`, QUIC v2 Initial decoy) и кэш Android Conscrypt CA.
- **Изоляция DNS:** перехват UDP и TCP (`:53`), маршрутизация DoH/DoT/UDP/TCP DNS через разрешённый узел (в том числе поверх HTTP/HTTPS/SOCKS5-прокси), раздельный кэш по узлу/сети/политике, защита от DNS-rebinding и декодирование chunked HTTP DoH-ответов.
- **Android-приложение (`org.bootfi.android`, `minSdk 29`, `targetSdk 35`):** 7 Compose-экранов, хранение секретов в `AndroidKeyStore` AES-256-GCM, импорт WireGuard `.conf` и прокси-URI, именованные профили, SAF-экспорт/импорт, плитка Quick Settings (с поддержкой блокировки экрана и Lockdown), автозапуск и встроенная проверка обновлений из GitHub Releases с верификацией SHA-256.
- **Автоматизация и релизы:** стенд `bootfi-bench` (`S01`–`S13`), скрипт аудита Debug/Release APK (`scripts/audit-apk.py`), скрипт гигиены индекса (`scripts/check-repo-hygiene.py`), CI и автоматический release-pipeline в `.github/workflows/`.
