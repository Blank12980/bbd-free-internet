# BootFI Telemetry Ingest (Cloudflare Worker → R2)

Приёмник анонимной opt-in телеметрии диагностик BootFI для обучения моделей подбора стратегий и классификации DPI.

## Приватность и формат хранения
- **Без PII:** не сохраняются IP-адреса, домены/SNI, `ANDROID_ID` или списки приложений. На edge добавляются только грубые метаданные сети (`cf_asn`, `cf_country`, `cf_colo`).
- **Партиционирование в R2:** `raw/v1/dt=YYYY-MM-DD/hr=HH/<uuid>.jsonl.gz` (NDJSON, сжатый gzip).
- **Ограничения:** батч ≤ 64 КиБ, до 100 событий за запрос, строгий allowlist полей (`schema_version = 1`).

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
```

Рекомендуется включить в R2 **Object Lifecycle Rule** на префикс `raw/` — автоудаление через 60 дней.

## Автодеплой через GitHub Actions
Добавьте в Settings → Secrets репозитория:
- `CLOUDFLARE_API_TOKEN` (права: Workers Scripts Edit, Workers R2 Storage Edit)
- `CLOUDFLARE_ACCOUNT_ID`

Затем запустите workflow **Deploy Telemetry Worker** вручную через вкладку Actions.

## Чтение датасета в Google Colab (DuckDB)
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
df = con.execute("SELECT * FROM read_json_auto('r2://bootfi-telemetry/raw/v1/dt=*/hr=*/*.jsonl.gz')").df()
```
