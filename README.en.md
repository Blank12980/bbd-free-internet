# BootFI

[Русский](README.md) | **English**

[![BootFI CI](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Blank12980/bbd-free-internet?label=Release)](https://github.com/Blank12980/bbd-free-internet/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Android](https://img.shields.io/badge/Android-10%2B%20(API%2029%E2%80%9335)-3DDC84.svg)](android/app/build.gradle.kts)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)

**Unified network routing and protection system for Android (no root).** BootFI lets the user define where traffic must go through a trusted tunnel or proxy, where direct egress is permitted, and how local compatibility behaves — enforcing fail-closed isolation per flow while explaining every decision.

## Key Features

- **Out-of-the-Box Stacked Domain Profiles & Smart DNS:** 3 built-in domain packs enabled by default (**Base Pack** for YouTube/Telegram/Discord/WhatsApp, **Social** for Instagram/Facebook/Threads/X/Signal/Viber, and **AI** for ChatGPT/Claude/Google AI/Meta AI/Grok/Perplexity/Copilot) with top-down (`▲`/`▼`) priority and custom user profiles. A built-in **Smart DNS** catalog (`18` DoH/DoT providers plus custom entries) bypasses geo-blocks and DNS tampering, while L7 root-cause diagnostics distinguishes path DPI (`PATH_DPI_TLS` / `PATH_DPI_16K_THROTTLE` / `PATH_IP_BLOCKED`), origin blocks (`SERVICE_GEO_BLOCKED` / `SERVICE_WAF_CHALLENGE`), poisoned DNS (`DNS_POISONED`), and combined blocks (`BOTH_PATH_AND_SERVICE`).
- **Per-App Manual Policies & Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`):** Per-app rules are **manual-only** (excluded from Auto-Tune, with optional per-app DNS override) and default to higher priority than domain profiles (`APP_RULES_FIRST`, toggleable to `DOMAIN_PROFILES_FIRST`). Mandatory tunnel rules never silently downgrade to direct egress; unknown UIDs fail closed (`UnknownOwnerFailClosed`).
- **Native Rust Core + Android `VpnService` + Serverless WSS Relay:** Userspace TCP/IP (`smoltcp` with immediate TUN ACK), IP-level WireGuard (`boringtun`) with optional **AmneziaWG (`Jc/Jmin/Jmax/S1/S2/H1–H4`)** obfuscation, SOCKS5 (`CONNECT` + `UDP ASSOCIATE`), HTTP/HTTPS `CONNECT`, and **`NodeKind::WssRelay`** for personal Google Cloud Run / Cloudflare Workers relays ([guide](docs/serverless-relay.md)), plus optional live Wi-Fi → Cellular onboarding calibration.
- **DNS Isolation & Platform Guardrails:** Intercepts UDP & TCP DNS (`:53`), routes DoH/DoT/UDP/TCP DNS strictly via permitted nodes (including DoH/DoT over proxies and explicit `Strict` / `Balanced` / `MaxAvailability` fallback modes), partitions cache by `(net_gen, policy_ver, node_id)` with DNS-rebinding guards, detects Android Private DNS (`Strict`) conflicts and Captive Portals with timed bypass expiry.
- **Transparent Traffic Breakdown, Non-Mutating AutoTune & Privacy Center:** Home surfaces separate **Direct**, **Tunnel/Proxy**, **Blocked**, and **DNS failed** counters without misleading single-node hero assumptions; autonomous tuning applies temporary runtime overlays over the user's saved profile (with explicit Revert or Save), local quality history honors retention policy (`Session only` by default), and background network behaviors are independently gated in the **Privacy & Data** center.
- **Android Keystore Secrets & Sanitized Diagnostics:** Private keys and proxy passwords are encrypted with `AndroidKeyStore` AES-256-GCM and redacted from exported profiles and diagnostic snapshots.
- **16 KB Page-Size & GitHub Releases Ready:** `minSdk 29`, `targetSdk 35`, `foregroundServiceType="systemExempted"`, stripped 16 KB ELF-aligned `.so` libraries (`arm64-v8a`, `x86_64`, `armeabi-v7a`), WireGuard / AmneziaWG `.conf` and proxy URI import, multi-profile storage, and SHA-256-verified in-app updates via GitHub Releases.

## Install & Updates (GitHub Releases)

1. Download the signed `bootfi-vX.Y.Z-universal-release.apk` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Blank12980/bbd-free-internet/releases).
2. Verify the SHA-256 digest against `SHA256SUMS.txt`.
3. In-app update checks in **System → Updates (GitHub Releases)** query `Blank12980/bbd-free-internet` releases, verify SHA-256 before launch, and open the Android installer.

## Prerequisites

- **Rust:** `1.82+` with `aarch64-linux-android`, `x86_64-linux-android`, `armv7-linux-androideabi`, `rustfmt`, `clippy`.
- **Android SDK & NDK:** Platform `android-35`, Build-Tools `35.0.0`, NDK `27.2.12479018`.
- **JDK:** JDK 17 or JDK 21 (`JAVA_HOME`).
- **Python:** `3.10+` for APK & repository hygiene checks.

## Quickstart

```powershell
# 1. Verify Rust workspace (format, clippy, unit & isolated bench E2E suite)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p bootfi-bench

# 2. Cross-compile Rust JNI core for arm64-v8a, x86_64, armeabi-v7a
powershell -ExecutionPolicy Bypass -File scripts\build-native-android.ps1

# 3. Run Android unit tests, lint, and build Debug/Release APKs
.\android\gradlew.bat -p android testDebugUnitTest lintDebug assembleDebug assembleRelease

# 4. Audit APK (ABIs, 16 KB ELF/ZIP alignment, no leaked secrets) & Git index hygiene
python scripts\audit-apk.py android\app\build\outputs\apk\debug\app-debug.apk
python scripts\check-repo-hygiene.py
```

## Documentation (Russian Primary)

- [README.md](README.md) — Russian overview.
- [PASSPORT.md](PASSPORT.md) — technical repo passport (RU).
- [ARCHITECTURE.md](ARCHITECTURE.md) — crates, JNI boundary, data plane, and security invariants (RU).
- [DESIGN.md](DESIGN.md) — Material 3 tokens, components, and screen specs (RU).
- [DEPLOY.md](DEPLOY.md) — release signing, 16 KB alignment verification, GitHub Releases, and rollback (RU).
- [CHANGELOG.md](CHANGELOG.md) — release history (RU).
- [docs/telegram-cf-worker.md](docs/telegram-cf-worker.md) — optional Cloudflare Worker WebSocket Relay setup for mobile IP-block fallback.
- [docs/serverless-relay.md](docs/serverless-relay.md) — personal serverless WSS Relay setup (Cloudflare Workers & Google Cloud Run).

## License

Licensed under the [Apache-2.0](LICENSE-APACHE) License.
