package org.bootfi.android.data

import org.bootfi.android.model.PrivacyConsentState

enum class OutboundEndpointCategory {
    UPDATES_CHECK,
    CF_DIRECTORY_REFRESH,
    ACTIVE_DPI_PROBES,
    NODE_PROBES,
    DNS_RESOLVER,
    CF_PROXY_RELAY,
    SIGNED_WASM_TRANSPORTS,
    RUST_PLUGINS,
    EXTERNAL_PROXY_POOLS,
    DNS_TUNNELING,
    UNIFIED_PUSH_BOOTSTRAP,
    EXTERNAL_URNETWORK_HOOK,
    PERSONAL_CF_WORKER,
    CLOUDFLARE_API_PROVISIONING,
    ANONYMOUS_TELEMETRY,
}

enum class OutboundConsentMode {
    OPT_OUT_DEFAULT_ON,
    OPT_IN_DEFAULT_OFF,
    MANUAL_TRIGGER_ONLY,
    USER_CONFIGURED_DNS,
}

data class OutboundEndpointEntry(
    val category: OutboundEndpointCategory,
    val recipient: String,
    val endpointSummary: String,
    val purpose: String,
    val dataDisclosed: String,
    val consentMode: OutboundConsentMode,
    val revocationEffect: String,
) {
    fun isEnabled(consents: PrivacyConsentState): Boolean = when (category) {
        OutboundEndpointCategory.UPDATES_CHECK -> consents.autoCheckUpdates
        OutboundEndpointCategory.CF_DIRECTORY_REFRESH -> true
        OutboundEndpointCategory.ACTIVE_DPI_PROBES -> consents.backgroundAutoTuneProbes
        OutboundEndpointCategory.NODE_PROBES -> true
        OutboundEndpointCategory.DNS_RESOLVER -> true
        OutboundEndpointCategory.CF_PROXY_RELAY -> consents.allowExternalCfProxyRelay
        OutboundEndpointCategory.SIGNED_WASM_TRANSPORTS -> consents.allowSignedWasmTransports
        OutboundEndpointCategory.RUST_PLUGINS -> consents.allowRustPlugins
        OutboundEndpointCategory.EXTERNAL_PROXY_POOLS -> consents.allowExternalProxyScrapers
        OutboundEndpointCategory.DNS_TUNNELING -> consents.allowDnsTunneling
        OutboundEndpointCategory.UNIFIED_PUSH_BOOTSTRAP -> consents.allowUnifiedPushBootstrap
        OutboundEndpointCategory.EXTERNAL_URNETWORK_HOOK -> consents.allowExternalUrnetworkSdk
        OutboundEndpointCategory.PERSONAL_CF_WORKER -> false
        OutboundEndpointCategory.CLOUDFLARE_API_PROVISIONING -> false
        OutboundEndpointCategory.ANONYMOUS_TELEMETRY -> consents.allowAnonymousTelemetry
    }
}

object OutboundEndpointRegistry {
    val entries: List<OutboundEndpointEntry> = listOf(
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.UPDATES_CHECK,
            recipient = "GitHub Releases API (api.github.com, github.com, *.githubusercontent.com)",
            endpointSummary = "HTTPS GET /repos/<owner>/<repo>/releases/latest & release assets",
            purpose = "Check for signed Android APK releases and download verified updates",
            dataDisclosed = "App version in User-Agent/HTTPS metadata and client IP; no device IDs or tokens",
            consentMode = OutboundConsentMode.OPT_OUT_DEFAULT_ON,
            revocationEffect = "Cancels active update checks and stops automatic release polling until you tap Check manually",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.CF_DIRECTORY_REFRESH,
            recipient = "Configured Cloudflare CDN endpoint directory host",
            endpointSummary = "HTTPS GET JSON/text endpoint list (manual action only)",
            purpose = "Refresh LocalCompat proxy candidate IPs when you press Refresh endpoints",
            dataDisclosed = "Standard HTTPS request metadata and client IP; never triggered in the background",
            consentMode = OutboundConsentMode.MANUAL_TRIGGER_ONLY,
            revocationEffect = "No background requests occur; user always initiates refresh manually",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.ACTIVE_DPI_PROBES,
            recipient = "User-configured probe targets (HTTPS/TLS test endpoints) over active network",
            endpointSummary = "TCP/TLS/HTTP probes triggered during Auto-Tune (includes 77.88.55.242:443 direct connectivity probe)",
            purpose = "Measure desync strategy success on the current network",
            dataDisclosed = "Probe SNI/HTTP requests to test domains and client IP",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Cancels running Auto-Tune job immediately and skips automatic probes on network switches",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.NODE_PROBES,
            recipient = "Your configured proxy/tunnel servers (WireGuard, AmneziaWG, VLESS, Hysteria2, TrustTunnel, AnyTLS, WARP, TURN, WebRTC SFU, WebTunnel, SOCKS5, HTTP, HTTPS, WSS/XHTTP/XDRIVE Relay, LocalCompat)",
            endpointSummary = "TCP/TLS/QUIC connect & optional probe to node endpoints",
            purpose = "Verify node reachability and latency when you test nodes or connect",
            dataDisclosed = "Node handshake credentials/headers only to your configured node",
            consentMode = OutboundConsentMode.MANUAL_TRIGGER_ONLY,
            revocationEffect = "Only runs when VPN connects or when you manually test a node",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.DNS_RESOLVER,
            recipient = "Configured DoH/DoT resolver and explicitly configured backup DoH endpoints",
            endpointSummary = "Encrypted DoH/DoT (or OS/UDP only in Max Availability mode)",
            purpose = "Resolve hostnames required by active connections without leaking queries in Strict/Balanced modes",
            dataDisclosed = "Queried domain names and client/tunnel IP to your chosen resolver",
            consentMode = OutboundConsentMode.USER_CONFIGURED_DNS,
            revocationEffect = "Controlled directly in Protection -> DNS fallback policy",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.CF_PROXY_RELAY,
            recipient = "External Telegram CF Proxy relay endpoint (if configured in LocalCompat node)",
            endpointSummary = "Relay connection via external CF proxy infrastructure",
            purpose = "Optional relay transport for LocalCompat nodes when explicitly opted in",
            dataDisclosed = "Traffic routed through the external relay sees destination & relay session metadata",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately strips telegramCfProxyEnabled from runtime policy and reloads active VPN engine",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.SIGNED_WASM_TRANSPORTS,
            recipient = "User-configured Ed25519-signed W.A.T.E.R. (.wasm) upstream relay endpoints",
            endpointSummary = "Sandboxed wasmi transport (strictly pinned Ed25519 + fuel/memory caps)",
            purpose = "Run signed hot-swappable obfuscation transports without rebuilding the APK",
            dataDisclosed = "Transformed stream bytes only to the configured node upstream host",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately disables all WasmTransport nodes in runtime policy",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.RUST_PLUGINS,
            recipient = "User-installed Ed25519-signed (or dev-pinned) Rust/WASM plugins",
            endpointSummary = "Sandboxed wasmi ABI v1 runtime with manifest capability & SSRF enforcement",
            purpose = "Extend BootFI with custom transports, DPI obfuscators, policy/DNS hooks, Strategy IR providers, diagnostics, and subscription parsers",
            dataDisclosed = "Only traffic/metadata explicitly permitted by each plugin's declared manifest capabilities and profile attachments",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately disables all Plugin nodes, clears runtime plugin attachments, and reloads the active VPN engine",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.EXTERNAL_PROXY_POOLS,
            recipient = "User-configured HTTPS ProxyIP / EdgeTunnel / Subscription URI pool URLs",
            endpointSummary = "Bounded HTTPS GET (<= 256 KiB, <= 512 entries, private IPs rejected)",
            purpose = "Fetch rotating clean-edge IPs or proxy subscriptions with local urltest health ranking",
            dataDisclosed = "Client IP to pool source; tunneled destination metadata visible to chosen third-party proxy",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately disables all ProxyPool nodes in runtime policy",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.DNS_TUNNELING,
            recipient = "User-configured recursive/DoH/DoT/TCP-53 resolvers and delegated tunnel domain",
            endpointSummary = "Encrypted X25519 + ChaCha20-Poly1305 DNS ARQ tunnel (no IP spoofing)",
            purpose = "Emergency low-bandwidth text/bootstrap access through mobile whitelists",
            dataDisclosed = "Encoded DNS queries under your delegated zone to the chosen resolver",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately disables all DnsTunnel nodes in runtime policy",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.UNIFIED_PUSH_BOOTSTRAP,
            recipient = "Your chosen FOSS UnifiedPush distributor (e.g., ntfy / NextPush; zero GMS)",
            endpointSummary = "Local Android broadcast receiver for Ed25519-signed bridge bundles",
            purpose = "Receive CenPush-style signed bootstrap drafts without rebuilding the app",
            dataDisclosed = "Push registration endpoint shared only with your chosen distributor",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Ignores incoming UnifiedPush broadcasts and stages no drafts",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.EXTERNAL_URNETWORK_HOOK,
            recipient = "Optional user-supplied URnetworkSdk.aar (if placed in android/app/libs/)",
            endpointSummary = "Reflection bridge to local loopback SOCKS5 proxy (not bundled in BootFI)",
            purpose = "Optional multi-hop residential dVPN hook without embedding Go/MPL binaries",
            dataDisclosed = "Managed by the external SDK only when explicitly installed and enabled",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Disconnects and stops invoking the optional URnetwork bridge",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.PERSONAL_CF_WORKER,
            recipient = "Your personal Cloudflare Worker (workers/personal-gateway)",
            endpointSummary = "HTTPS/WSS endpoints toggled per role (relay, DoH, Telegram WS, priors, updates mirror, diag, TURN, E2EE sync)",
            purpose = "Single deploy-once personal edge endpoint replacing multiple separate relays and mirrors",
            dataDisclosed = "Only traffic and metadata for the specific roles you enable; master RELAY_TOKEN stays in Android Keystore, Profile Sync is E2EE client-side",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Turning off a role or the master switch immediately restores previous DNS/Telegram settings and removes managed relay nodes",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.CLOUDFLARE_API_PROVISIONING,
            recipient = "Cloudflare API v4 (api.cloudflare.com)",
            endpointSummary = "HTTPS REST /client/v4 (token verify, subdomain, KV, multipart Worker upload, RELAY_TOKEN secret)",
            purpose = "One-click in-app deployment & updates of your personal Cloudflare Worker (manual action only)",
            dataDisclosed = "Short-lived scoped API token sent strictly to api.cloudflare.com during deploy; wiped from memory immediately after completion",
            consentMode = OutboundConsentMode.MANUAL_TRIGGER_ONLY,
            revocationEffect = "Zero retention: token is never persisted to disk, Keystore, or ProfileConfig; revoke anytime in Cloudflare Dashboard",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.ANONYMOUS_TELEMETRY,
            recipient = "Configured Cloudflare Worker ingest endpoint (-> R2 bucket)",
            endpointSummary = "HTTPS POST /v2/telemetry (gzipped NDJSON/JSON batch, <= 96 KiB, unmetered only)",
            purpose = "Collect anonymous DPI probe metrics to train lightweight strategy-selection models",
            dataDisclosed = "Service class, network type, IPv4/IPv6 family, timings, error/status codes, strategy outcomes, rotating 24h salt, and coarse edge ASN/country; zero domains, SNI, raw IPs, or device IDs",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Immediately wipes the local telemetry buffer and stops all telemetry uploads",
        ),
    )
}
