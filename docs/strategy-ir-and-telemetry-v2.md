# BootFI — Strategy IR v1, Telemetry v2 & BootFI-Nano/Base Specification

Техническая спецификация фундамента BootFI перед публичным распространением и обучением нейросетевых моделей выбора стратегий (**BootFI-Base** и **BootFI-Nano**).

## 1. Strategy IR v1

Компактный 5–20-байтовый байткод ортогональных сетевых примитивов с единым валидатором (`validate_strategy_ir`) и маской действий (`IrActionMask`) для Android non-root и стенда `dpi_lab`.

### 1.1. Уровни возможностей (RuntimeCaps)

| Уровень | Примитивы | Доступность |
| --- | --- | --- |
| **Tier A (`ANDROID_NON_ROOT`)** | `SPLIT`, `TLSREC_SPLIT`, `MULTI_SPLIT`, `DISORDER`, `OOB`, `FAKE_DECOY`, `TLSREC_VER_FUZZ`, `HTTP_MANGLE`, `SNI_PADDING`, `WINDOW_CLAMP`, `MSS_CLAMP`, `DELAY_MS`, `TCP_CHUNK_CAP`, `HANDSHAKE_PACE`, `QUIC_*`, `DNS_MODE`, `EDGE_POOL_HINT` | Разрешены на Android (VpnService non-root) и в `dpi_lab` |
| **Tier B (`LINUX_ROOT_LAB`)** | `RAW_BADSUM`, `RAW_BADSEQ`, `RAW_MD5SIG`, `RAW_TCP_OVERLAP`, `RAW_RST_INJECT` | `MASKED = 0` на `ANDROID_NON_ROOT`, только `dpi_lab` / desktop-root |

### 1.2. Бинарный формат (Wire Format)

* **Byte 0:** `version` (4 бита = `0x1`) | `trigger` (4 бита: `0x0 DirectNoop`, `0x1 TlsClientHello`, `0x2 HttpFirstRequest`, `0x3 TcpFirstPayload`, `0x4 TcpAfterBytes`, `0x5 QuicInitial`, `0x6 UdpInitial`, `0x7 DnsQuery`).
* **Byte 1:** `flags` (4 бита: `bit0 HAS_TRIGGER_ARG`, `bit1 PRESERVE_TLS_TRANSCRIPT`, `bit2 IPV4_AND_IPV6_SAFE`, `bit3 RESERVED`) | `op_count` (4 бита: `0..=8`).
* **Опционально Byte 2..3:** `trigger_arg` (`u16` big-endian, присутствует при `HAS_TRIGGER_ARG = 1`).
* **Инструкции:** `op_count × 3` байта: кортежи `(opcode: u8, arg0: u8, arg1: u8)`.
* **Каноническая строка:** `v1:<lowercase-hex>` (регулярное выражение `^v1:[0-9a-f]{4,56}$`).

### 1.3. Правила валидации и Action Mask

* Бюджеты: `op_count <= 8`, суммарный `DELAY_MS <= 250` мс, суммарные повторы `FAKE_DECOY <= 4`, `MSS_CLAMP >= 88` Б, `WINDOW_CLAMP >= 64` Б.
* Контекст `BinaryNoise` (WhatsApp Noise `WA\x06\x03`, порт 5222, MTProto Raw): запрещены `OOB`, `TLSREC_*`, `SNI_*`, `HTTP_MANGLE`, `FAKE_DECOY` и `MSS_CLAMP < 536` Б.
* Совместимость: `TLSREC_SPLIT` обязан стоять строго до L4 TCP-сегментации; `OOB` несовместим с `MULTI_SPLIT > 4`; pre-connect опции не дублируются; при известной оценке хопов из `DesyncStrategyCache` (`ttl_probe`) в `IrExecutionContext.estimated_hops` передаётся измеренное число хопов, а при неизвестном — `auto_ttl_delta` безопасно деградирует до `abs_ttl = 3` (при `< 4` хопах `FakeTtlWhitelist` отключается, чтобы decoy не дошёл до сервера).

## 2. Telemetry v2

* **Приватность:** нулевое содержание PII (нет IP, доменов, SNI, URL, имён пакетов, `ANDROID_ID`, SSID/BSSID). Временная метка `ts_bucket_s` округляется до 15-минутного окна (900 с); `session_salt` (128-бит hex) ротируется раз в 24 часа или при смене сети.
* **Устранение `inconclusive`:** добавлены `syn_rtt_ms`, `fail_or_ttfb_ms`, `rst_latency_ratio`, срез `TCP_INFO`, честный `peer_ttl` + `ttl_source`, контрфактическая разметка (`desync_counterfactual`: direct упал, Strategy IR прошёл L7), дифференциальные пробы (`diff_outcome`) и 5–10% exploration-проб (`is_exploration = true`).
* **Cloudflare Worker (`workers/telemetry-ingest/`):** принимает `schema_version = 1` (`raw/v1/...`) и `schema_version = 2` (`raw/v2/...`), проверяет `strategy_ir` по `^v1:[0-9a-f]{4,56}$`, квантирует `ts_bucket_s`, обновляет `meta/coverage_v2.json` и отдаёт срез покрытия на `GET /v2/coverage`.

## 3. Sim-to-Real и модели BootFI-Base / BootFI-Nano

Пайплайн `scripts/ai/sim2real_pipeline.py` генерирует многопровайдерные (multi-ASN) синтетические эпизоды барьеров ТСПУ, обучает 3-головую модель **BootFI-Base** (`root_cause`, `next_probe`, `strategy_ir`), дистиллирует легковесную **BootFI-Nano**, квантирует её в `int8` (~4–300 КиБ) и экспортирует чистый Rust-модуль `core/bootfi-model/src/nano_model.rs` с нулевыми внешними ML-зависимостями.

* **Состояние в живом трафике:** в `InBandOrchestrator` подключены реальные признаки `ch_bytes` и `has_pq_or_ech` (вместо заглушек `517`/`false`) и точная атрибуция `record_failure_of`/`record_success_of`, однако влияние Nano на выбор стратегии в живом трафике (`AUTO` и явный режим) по умолчанию отключено (`LocalCompatProfile.search_flags.nano_live_enabled = false`) в пользу байесовского ранжирования с 24-часовым затуханием.
* **Критерий включения:** скрипт `scripts/ai/compare_nano_vs_bayesian.py` сравнивает BootFI-Nano с байесовской формулой на отложенной (holdout) выборке; повторное включение Nano в продакшене допускается только при подтверждённом преимуществе на реальных данных.
