# BootFI Telemetry Ingest (Cloudflare Worker → R2)

Приёмник анонимной телеметрии диагностик BootFI (`schema_version = 1` и `schema_version = 2`) для обучения моделей подбора стратегий **BootFI-Base** и **BootFI-Nano**.

## Приватность и формат хранения
- **Без PII:** не сохраняются IP-адреса, домены/SNI, `ANDROID_ID` или списки приложений. На edge добавляются только грубые метаданные сети (`cf_asn`, `cf_country`, `cf_colo`).
- **Партиционирование в R2:**
  - `raw/v1/dt=YYYY-MM-DD/hr=HH/<uuid>.jsonl.gz` (обратная совместимость для клиентов v1.4.2–v1.5.0);
  - `raw/v2/dt=YYYY-MM-DD/hr=HH/<uuid>.jsonl.gz` (структурированная схема Telemetry v2 + Strategy IR v1);
  - `meta/coverage_v2.json` (агрегированный срез покрытия ASN / colo / доли `inconclusive`).
- **Ограничения и валидация:**
  - `POST /v1/telemetry` и `POST /v2/telemetry` принимают обе версии схемы (`1` и `2`);
  - батч ≤ 96 КиБ (v2) / ≤ 64 КиБ (v1), до 100 событий за запрос;
  - `strategy_ir` проверяется по регулярному выражению `^v1:(?:[0-9a-f]{2}){2,28}$`;
  - `ts_bucket_s` принудительно квантируется до 15-минутного окна (`900` с);
  - строгий allowlist полей на верхнем уровне и в группах `net`, `target`, `action`, `outcome`, `metrics`, `diag`.

## Ограничение частоты запросов (Rate Limiting)
Перед публикацией в продакшен рекомендуется настроить Cloudflare WAF Rate Limiting rules на маршруты `/v1/telemetry`, `/v2/telemetry` и `/v2/coverage` (например, 10–30 POST/мин с IP на ingest и 60 GET/мин на `/v2/coverage`) для защиты от исчерпания квоты записей R2 Class A и конфликтов обновления `meta/coverage_v2.json`.

## Локальное тестирование (Node.js ≥ 20)

```bash
cd workers/telemetry-ingest
node --test test/ingest.test.mjs
```

## Быстрый деплой (Wrangler)

```bash
cd workers/telemetry-ingest
npx wrangler login
npx wrangler r2 bucket create bootfi-telemetry
npx wrangler deploy
```

Проверка:
```bash
curl https://bootfi-telemetry-ingest.<your-subdomain>.workers.dev/health
curl https://bootfi-telemetry-ingest.<your-subdomain>.workers.dev/v2/coverage
```

## Чтение датасета v2 в Google Colab (DuckDB)
```python
import duckdb
con = duckdb.connect()
con.execute("INSTALL httpfs; LOAD httpfs;")
con.execute("""
CREATE SECRET r2 (
  TYPE R2,
  KEY_ID '<R2_ACCESS_KEY_ID>',
  SECRET '<R2_SECRET_ACCESS_KEY>',
  ACCOUNT_ID '<CF_ACCOUNT_ID>'
);
""")
df = con.execute("SELECT * FROM read_json_auto('r2://bootfi-telemetry/raw/v2/dt=*/hr=*/*.jsonl.gz')").df()
```
