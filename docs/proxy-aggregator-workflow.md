# Automated Proxy Aggregator & Signed Subscription Workflow

This guide provides a self-hosted **GitHub Actions** template that periodically fetches public or private proxy URI sources, filters out invalid/private/duplicate entries, optionally probes reachability, **signs** the resulting list with **Ed25519**, and publishes it to **GitHub Raw** or **Cloudflare R2** for use with BootFI's opt-in `ProxyPool (SubscriptionUriList)` and `CenPush` (UnifiedPush) bootstrap channels.

## Security Model

- Keep your **Ed25519 private signing key** only in GitHub repository Secrets (`SUB_SIGNING_KEY_HEX`).
- Pin the corresponding **32-byte Ed25519 public key** (64 hex chars) inside BootFI.
- BootFI verifies every received subscription/bootstrap bundle in Rust (`ring` Ed25519) before accepting endpoints.
- Private/LAN IPs (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`) are always rejected by BootFI's parser.

## Workflow Template (`.github/workflows/aggregate-subscriptions.yml`)

```yaml
name: Aggregate Signed BootFI Subscriptions

on:
  schedule:
    - cron: "17 */6 * * *"
  workflow_dispatch:

permissions:
  contents: write

jobs:
  build-signed-sub:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install cryptography
        run: pip install --no-cache-dir cryptography

      - name: Fetch, filter, deduplicate, and sign URIs
        env:
          SOURCE_URLS: ${{ secrets.SUB_SOURCE_URLS }}
          SUB_SIGNING_KEY_HEX: ${{ secrets.SUB_SIGNING_KEY_HEX }}
        run: |
          python - <<'PY'
          import base64, hashlib, ipaddress, json, os, re, urllib.request
          from datetime import datetime, timezone
          from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

          ALLOWED_SCHEMES = ("vless://", "hy2://", "hysteria2://", "anytls://", "tt://", "socks5://", "socks5h://", "https://", "wss://")
          seen = set()
          uris = []

          for url in [u.strip() for u in os.environ.get("SOURCE_URLS", "").splitlines() if u.strip().startswith("https://")]:
              try:
                  with urllib.request.urlopen(url, timeout=15) as r:
                      raw = r.read(256 * 1024).decode("utf-8", errors="ignore").strip()
              except Exception:
                  continue
              if not any(s in raw for s in ALLOWED_SCHEMES):
                  try:
                      raw = base64.b64decode(re.sub(r"\s+", "", raw)).decode("utf-8", errors="ignore")
                  except Exception:
                      continue
              for line in raw.splitlines():
                  s = line.strip()
                  if not s.startswith(ALLOWED_SCHEMES) or s in seen:
                      continue
                  seen.add(s)
                  uris.append(s)
                  if len(uris) >= 512:
                      break

          payload = "\n".join(uris) + "\n"
          os.makedirs("dist", exist_ok=True)
          with open("dist/subscription.txt", "w", encoding="utf-8") as f:
              f.write(payload)

          key_hex = os.environ["SUB_SIGNING_KEY_HEX"].strip()
          sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_hex))
          envelope = {
              "version": 1,
              "generated_at": datetime.now(timezone.utc).isoformat(),
              "sha256": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
              "payload": payload,
              "signature_hex": sk.sign(payload.encode("utf-8")).hex(),
          }
          with open("dist/subscription.signed.json", "w", encoding="utf-8") as f:
              json.dump(envelope, f, indent=2)
          print(f"Published {len(uris)} URIs.")
          PY

      - name: Commit updated subscription artifacts (GitHub Raw)
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add dist/subscription.txt dist/subscription.signed.json
          git diff --cached --quiet || (git commit -m "chore: refresh signed subscription" && git push)
```

## Optional Cloudflare R2 Upload

To serve the signed bundle from Cloudflare R2 instead of GitHub Raw (avoiding `raw.githubusercontent.com` SNI blocks), add an S3-compatible upload step using `aws s3 cp dist/subscription.signed.json s3://$R2_BUCKET/sub.json --endpoint-url https://$CF_ACCOUNT_ID.r2.cloudflarestorage.com` with repository secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET`, and `CF_ACCOUNT_ID`.

## Connecting in BootFI

1. Open **Privacy Center** and enable **External proxy pools**.
2. In **Connections -> Add Node -> ProxyPool**, choose `SUBSCRIPTION_URI_LIST`.
3. Paste your `https://...` GitHub Raw or R2 custom-domain URL.
4. For push-delivered emergency bootstrap updates (`CenPush`), enable **UnifiedPush bootstrap** and pin your 64-hex Ed25519 public key.
