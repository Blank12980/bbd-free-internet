# BootFI

[Русский](README.md) | **English**

[![BootFI CI](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml/badge.svg)](https://github.com/Blank12980/bbd-free-internet/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Blank12980/bbd-free-internet?label=Release)](https://github.com/Blank12980/bbd-free-internet/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Android](https://img.shields.io/badge/Android-10%2B%20(API%2029%E2%80%9335)-3DDC84.svg)](android/app/build.gradle.kts)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange.svg)](Cargo.toml)

**Unified network routing and protection system for Android (no root).** BootFI lets the user define where traffic must go through a trusted tunnel or proxy, where direct egress is permitted, and how local compatibility behaves — enforcing fail-closed isolation per flow while explaining every decision.

## Key Features

- **Out-of-the-Box Base Pack & Self-Healing Strategy Auto-Tune:** **Base Pack** (YouTube/Telegram/Discord/WhatsApp) is enabled by default with local DPI desync and Telegram WS/CF Relay; additional domain packs (**Social**, **AI**, and user-created profiles) with top-down (`▲`/`▼`) priority unlock once an external VPN, proxy, or WSS Relay node is enabled in **Nodes**. BootFI rechecks per-service and per-host strategies every **6 hours**. Persistent failures on one service can trigger an earlier search. If connectivity or diagnostics fail, BootFI keeps the working settings and retries up to three times in 30 minutes. HTTP 5xx responses alone do not trigger a new search.
- **Per-App Manual Policies & Kill Switch (`Strict`, `Selective`, `AutoDirectAllowed`):** Per-app rules are **manual-only** (excluded from Auto-Tune, with optional per-app DoH/DNS override) and default to higher priority than domain profiles (`APP_RULES_FIRST`, toggleable to `DOMAIN_PROFILES_FIRST`). Mandatory tunnel rules never silently downgrade to direct egress; unknown UIDs fail closed (`UnknownOwnerFailClosed`).
- **Native Rust Core + Android `VpnService` + Advanced Transports:** Userspace TCP/IP (`smoltcp`), WireGuard (`boringtun`) with **AmneziaWG 1.0/2.0/3.1**, **VLESS / REALITY**, **Hysteria2** (QUIC/H3 + Salamander), **WARP / MASQUE H3**, **TrustTunnel**, **AnyTLS**, **TURN**, pure-Rust **WebRTC SFU**, **WebTunnel**, **XHTTP** (H2 `stream-one` + URL migration), **XDRIVE** (S3 SigV4 + E2E AEAD), **DnsTunnel** (ARQ / TCP-53 / HTTPS RR), signed **`W.A.T.E.R.` (`wasmi`)** modules, GMS-free **`UnifiedPush`** bootstrap, and optional `URnetworkSdk.aar` hook ([details](docs/advanced-transports.md), [serverless relay](docs/serverless-relay.md), [GitHub Actions aggregator](docs/proxy-aggregator-workflow.md)).
- **Clean DNS Without Censorship Bypass Routing:** Intercepts UDP & TCP DNS (`:53`), routes encrypted DoH/DoT DNS strictly via permitted nodes (`Strict` / `Balanced` / `MaxAvailability`), partitions cache by `(net_gen, policy_ver, node_id)` with DNS-rebinding guards, detects Android Private DNS (`Strict`), Captive Portals, and competing active VPNs (filtering out inactive IMS/VoWiFi IPsec interfaces).
- **Transparent Traffic Breakdown, Non-Mutating AutoTune & Privacy Center:** Home surfaces separate **Direct**, **Tunnel/Proxy**, **Blocked**, and **DNS failed** counters without misleading single-node hero assumptions; autonomous tuning applies temporary runtime overlays over the user's saved profile (with explicit Revert or Save), local quality history honors retention policy (`Session only` by default), and background network behaviors are independently gated in the **Privacy & Data** center.
- **Android Keystore Secrets & Sanitized Diagnostics:** Private keys and proxy passwords are encrypted with `AndroidKeyStore` AES-256-GCM and redacted from exported profiles and diagnostic snapshots.
- **16 KB Page-Size & GitHub Releases Ready:** `minSdk 29`, `targetSdk 35`, `foregroundServiceType="systemExempted"`, stripped 16 KB ELF-aligned `.so` libraries (`arm64-v8a`, `x86_64`, `armeabi-v7a`), WireGuard / AmneziaWG `.conf` and proxy URI import, multi-profile storage, and SHA-256-verified in-app updates via GitHub Releases.

### What AutoTune checks

Tap a service on Home to see the result for each address and run a focused check. If the profile defines a separate probe for a feature such as Discord Gateway, BootFI checks that feature directly. Use **Check all** for a full run. Switching an automatically selected route keeps established connections open.

When a retry is scheduled, Home shows the time remaining and a pause button. Manual checks respect server cooldowns. Without permission to run in the background, BootFI waits for you to start a check. On public Wi-Fi, complete sign-in first. Restoring your own settings pauses AutoTune until you resume it or reconnect the VPN.

BootFI checks TLS and service responses when comparing IPv4 and IPv6 addresses. Six early ClientHello split variants are available. Discord Gateway readiness requires a valid Hello. Voice health uses observed two-way UDP traffic. A successful page or thumbnail check cannot establish video playback quality.

Full diagnostics can test QUIC v1 and v2 when the target permits QUIC probes and UDP/443. `UDP` and `VN` indicate a reply without a verified connection. `TLS ✓` confirms certificate verification. `HTTP/3` shows a recognized status code. `?` indicates insufficient evidence.

Enable **CONNECT-UDP** in the HTTPS proxy editor only for a trusted node that supports HTTP/1.1 Upgrade and MASQUE capsules. It is off by default. The proxy receives destination addresses and UDP datagrams. Ordinary HTTPS CONNECT supports TCP only.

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
- [docs/serverless-relay.md](docs/serverless-relay.md) — personal serverless WSS/XHTTP Relay setup (Cloudflare Workers & Google Cloud Run).
- [docs/advanced-transports.md](docs/advanced-transports.md) — advanced transports reference (VLESS/REALITY, Hysteria2, WARP, TrustTunnel, AnyTLS, TURN, WebRTC SFU, WebTunnel, W.A.T.E.R. v1, UnifiedPush).
- [docs/proxy-aggregator-workflow.md](docs/proxy-aggregator-workflow.md) — GitHub Actions Ed25519-signed subscription aggregator.
- [docs/plugins.md](docs/plugins.md) — hybrid Rust/WASM plugin system (`.bfplug`, `bootfi-plugin-sdk`, 11 hooks, Ed25519 signing, and Android UI, RU).

## License

Licensed under the [Apache-2.0](LICENSE-APACHE) License.
