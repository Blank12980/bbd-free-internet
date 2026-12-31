# BootFI

[Русский](README.md) | **English**

[![BootFI CI](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Blank12980/bbd-free-internet?label=Release)](https://github.com/Blank12980/bbd-free-internet/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Android](https://img.shields.io/badge/Android-10%2B%20(API%2029%E2%80%9335)-3DDC84.svg)](android/app/build.gradle.kts)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)

**Unified network routing and protection system for Android (no root).** BootFI lets you define precisely which traffic must traverse a trusted tunnel or proxy, where direct egress is permitted, and how local compatibility behaves — enforcing fail-closed isolation per flow while explaining every decision.

## Key Features

- **Out-of-the-Box Layered Domain Profiles & Self-Healing Auto-Tune:** **Base Pack** (YouTube/Telegram/Discord/WhatsApp) is enabled by default with local DPI desync and Telegram WS/CF Relay; additional packs (**Social**, **AI**, and user-created profiles) with top-down (`▲`/`▼`) priority unlock once an external VPN, proxy, or WSS Relay node is enabled. BootFI rechecks per-service and per-host strategies every **6 hours**. Persistent failures on one service trigger an earlier search. If connectivity or diagnostics fail, BootFI keeps the working settings and retries up to three times within 30 minutes. HTTP 5xx responses alone do not trigger a new search.
- **Per-App Manual Policies & Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`):** Per-app rules are **manual-only** (excluded from Auto-Tune, with optional per-app DoH/DNS override) and default to higher priority than domain profiles (`APP_RULES_FIRST`, toggleable to `DOMAIN_PROFILES_FIRST`). Mandatory tunnel rules never silently downgrade to direct egress; unknown UIDs fail closed (`UnknownOwnerFailClosed`).
- **Native Rust Core + Android `VpnService` + Advanced Transports + Rust/WASM Plugins:** Userspace TCP/IP (`smoltcp`), WireGuard (`boringtun`) with **AmneziaWG 1.0/2.0/3.1**, **VLESS / REALITY**, **Hysteria2** (QUIC/H3 + Salamander), **WARP / MASQUE H3**, **TrustTunnel**, **AnyTLS**, **TURN**, pure-Rust **WebRTC SFU**, **WebTunnel**, **XHTTP** (H2 `stream-one` + URL migration), **XDRIVE** (S3 SigV4 + E2E AEAD), **DnsTunnel** (ARQ / TCP-53 / HTTPS RR), signed **`W.A.T.E.R.` (`wasmi`)** modules, **Rust/WASM Plugin ABI v1** (`.bfplug`, 11 hooks, Ed25519 signing, event-driven non-blocking socket bridge), GMS-free **`UnifiedPush`** bootstrap (per-registration token authenticated), and optional `URnetworkSdk.aar` hook ([details](docs/advanced-transports.md), [plugins](docs/plugins.md), [serverless relay](docs/serverless-relay.md), [GitHub Actions aggregator](docs/proxy-aggregator-workflow.md)).
- **Sleep Survival & Power Saving Settings:** Event-driven `smoltcp` / `poll(-1)` / adaptive `wg_tick` scheduling across screen-off and Doze, dead-session self-healing with resilient reconnect, Android battery optimization status card, `Performance / Balanced / Eco` power modes, and searchable per-app `Always / Balanced / Eco` controls in **System → Power Saving**.
- **Clean DNS Without Censorship Bypass Routing:** Intercepts UDP & TCP DNS (`:53`), routes encrypted DoH/DoT strictly via permitted nodes (including `Balanced` fallback DoH without plain UDP leaks), partitions cache by `(net_gen, policy_ver, node_id)` with DNS-rebinding guards, detects Android Private DNS (`Strict`), Captive Portals, and competing active VPNs (filtering out inactive IMS/VoWiFi IPsec networks).
- **Deploy-Once Universal Personal Cloudflare Worker (`workers/personal-gateway/`):** **1-click in-app auto-deploy** via direct Cloudflare API v4 (prefilled minimal-scope token link with zero token retention, 7-stage live stepper, bundled ES modules, free KV for sync, and `Deploy to Cloudflare` / Wrangler CLI fallback) plus independent toggles for 8 roles in **Worker settings** — Traffic Relay (`WSS`, `XHTTP` H2/`packet-up`, `XDRIVE` `BXD1`, `VLESS-WS`), Telegram WS (`/apiws/<sub-token>`), Private DoH (`/dns-query/<sub-token>`), Telemetry v2 & ASN Priors (`/v2/priors`), APK Update Mirror (`/updates/*` with local SHA-256 and APK signature checks), 20 KB Diag Beacon (`/diag/*`), Cloudflare Realtime TURN (`/turn/credentials`), and E2EE Profile Sync (`/sync/profile`, PBKDF2 + AES-256-GCM). Master `RELAY_TOKEN` stays strictly in `AndroidKeyStore` and never enters `ProfileConfig` JSON.
- **Transparent Traffic Breakdown, Non-Mutating AutoTune & Privacy Center:** Home separately surfaces **Direct**, **Tunnel/Proxy**, **Blocked**, and **DNS failed** counters without assuming a single active node in the hero header; autonomous tuning applies temporary runtime overlays over the saved profile (with explicit Revert or Save), local quality history honors retention policy (`Session only` by default), and optional background network behaviors are independently gated in **Privacy & Data**.
- **Android Keystore Secrets & Sanitized Diagnostics:** WireGuard keys and proxy passwords are encrypted with `AES/GCM/NoPadding` in `AndroidKeyStore` (with `v2:` per-ref AAD binding and backward-compatible legacy reads) and redacted from exported profiles and diagnostic snapshots.
- **16 KB Page-Size & Config Import Ready:** `minSdk 29`, `targetSdk 35`, `foregroundServiceType="systemExempted"`, 16 KB ELF-aligned `.so` libraries (`arm64-v8a`, `x86_64`, `armeabi-v7a`), WireGuard / AmneziaWG `.conf` and `socks5://`/`http://`/`https://` URI import, multiple named profiles, and SHA-256-verified in-app updates via GitHub Releases.

### What AutoTune checks

Tap a service on Home to inspect per-address results and run a focused check. If the profile defines a separate feature probe such as Discord Gateway, BootFI checks that feature directly. Use **Check all** for a full run. Established connections stay open when switching an automatically selected route.

When a retry is scheduled, Home shows the remaining time and a pause button. Server cooldowns apply to manual checks as well. Without permission for background probes, BootFI waits for your action. On public Wi-Fi, complete sign-in first. Restoring your own settings pauses AutoTune until you resume it or reconnect the VPN.

BootFI compares IPv4 and IPv6 addresses using TLS and service responses. Six early ClientHello split variants are available. Discord Gateway readiness requires a valid Hello. Call quality uses observed two-way UDP traffic. A passing page or thumbnail check does not guarantee video playback quality.

Full diagnostics can test QUIC v1 and v2 when the target permits QUIC probes and UDP/443. `UDP` and `VN` indicate a reply without a verified connection. `TLS ✓` confirms certificate verification. `HTTP/3` shows a recognized status code. `?` indicates insufficient evidence.

Enable **CONNECT-UDP** in the HTTPS proxy editor only for a trusted node that supports HTTP/1.1 Upgrade and MASQUE capsules. It is off by default. The proxy receives destination addresses and UDP datagrams. Ordinary HTTPS CONNECT supports TCP only.

## Install & Updates (GitHub Releases)

1. Open [GitHub Releases](https://github.com/Blank12980/bbd-free-internet/releases) and download the signed `bootfi-vX.Y.Z-universal-release.apk` (or `bootfi-vX.Y.Z-research-release.apk`) together with `SHA256SUMS.txt`.
2. Verify the SHA-256 checksum:
   ```powershell
   certutil -hashfile bootfi-v1.7.4-universal-release.apk SHA256
   ```
3. In-app update checks (`System → Updates (GitHub Releases)`) query this repository, verify SHA-256 against `SHA256SUMS.txt`, and launch the Android installer.

## Prerequisites

- **Rust:** `1.82+` with `aarch64-linux-android`, `x86_64-linux-android`, `armv7-linux-androideabi`, `wasm32-unknown-unknown`, `rustfmt`, and `clippy`.
- **Android SDK & NDK:** Platform `android-35`, Build-Tools `35.0.0`, NDK `27.2.12479018`.
- **JDK:** JDK 17 or JDK 21 (`JAVA_HOME`).
- **Node.js:** `20+` (optional, to run `workers/personal-gateway/` and `workers/telemetry-ingest/` tests locally).
- **Python:** `3.10+` for APK audit, repository hygiene, and script/AI pipeline tests.

## Quickstart (Development)

```powershell
# 1. Verify Rust workspace (format, clippy, tests & E2E bench S01–S13)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p bootfi-bench

# 2. Cross-compile Rust JNI core for arm64-v8a, x86_64, armeabi-v7a
powershell -ExecutionPolicy Bypass -File scripts\build-native-android.ps1

# 3. Android unit tests, Lint, and APK build (flavors: standard / research)
.\android\gradlew.bat -p android testStandardDebugUnitTest testResearchDebugUnitTest lintStandardDebug lintResearchDebug assembleStandardDebug assembleStandardRelease

# 4. Audit APK (ABIs, 16 KB ELF/ZIP alignment, no leaked secrets) & Git hygiene
python -B scripts\audit-apk.py android\app\build\outputs\apk\standard\debug\app-standard-debug.apk
python -B scripts\check-repo-hygiene.py
```

## Documentation Map

- [README.md](README.md) — Russian overview.
- [PASSPORT.md](PASSPORT.md) — technical repository passport: stack, layout, exact commands, and conventions.
- [ARCHITECTURE.md](ARCHITECTURE.md) — Rust crate architecture, JNI bridge, data plane, and security invariants.
- [DESIGN.md](DESIGN.md) — Material 3 design system, semantic palette, component states, and screens.
- [DEPLOY.md](DEPLOY.md) — release signing, 16 KB ELF/ZIP audit, telemetry manifest signing, GitHub Releases, and rollback.
- [CHANGELOG.md](CHANGELOG.md) — version history and notable changes.
- [docs/telegram-cf-worker.md](docs/telegram-cf-worker.md) — optional personal Telegram WS Relay (Cloudflare Worker) setup.
- [docs/serverless-relay.md](docs/serverless-relay.md) — personal serverless WSS/XHTTP Relay setup (Cloudflare Workers & Google Cloud Run).
- [workers/personal-gateway/README.md](workers/personal-gateway/README.md) — deploy-once universal personal Cloudflare Worker (8 toggleable roles).
- [docs/advanced-transports.md](docs/advanced-transports.md) — advanced transports reference (VLESS/REALITY, Hysteria2, WARP, TrustTunnel, AnyTLS, TURN, WebRTC SFU, WebTunnel, W.A.T.E.R. v1, UnifiedPush).
- [docs/proxy-aggregator-workflow.md](docs/proxy-aggregator-workflow.md) — GitHub Actions Ed25519-signed subscription aggregator.
- [docs/plugins.md](docs/plugins.md) — hybrid Rust/WASM plugin system (`.bfplug`, `bootfi-plugin-sdk`, 11 hooks, Ed25519 signing, and Android UI).
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) — contribution guidelines and vulnerability disclosure policy.

## License

Licensed under the [Apache-2.0](LICENSE-APACHE) License.
