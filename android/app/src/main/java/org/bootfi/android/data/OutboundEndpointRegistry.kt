package org.bootfi.android.data

import org.bootfi.android.model.PrivacyConsentState

enum class OutboundEndpointCategory {
    UPDATES_CHECK,
    CF_DIRECTORY_REFRESH,
    ACTIVE_DPI_PROBES,
    NODE_PROBES,
    DNS_RESOLVER,
    CF_PROXY_RELAY,
    SMART_DNS_RELAY,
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
        OutboundEndpointCategory.SMART_DNS_RELAY -> consents.allowSmartDnsRelay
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
            endpointSummary = "TCP/TLS/HTTP probes triggered during Auto-Tune",
            purpose = "Measure desync strategy success on the current network",
            dataDisclosed = "Probe SNI/HTTP requests to test domains and client IP",
            consentMode = OutboundConsentMode.OPT_IN_DEFAULT_OFF,
            revocationEffect = "Cancels running Auto-Tune job immediately and skips automatic probes on network switches",
        ),
        OutboundEndpointEntry(
            category = OutboundEndpointCategory.NODE_PROBES,
            recipient = "Your configured proxy/tunnel servers (WireGuard, AmneziaWG, SOCKS5, HTTP, HTTPS, WSS Relay, LocalCompat)",
            endpointSummary = "TCP/TLS connect & optional probe to node endpoints",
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
            category = OutboundEndpointCategory.SMART_DNS_RELAY,
            recipient = "Selected Smart DNS DoH/DoT providers (18 built-in + custom resolvers) for geo-blocked domains",
            endpointSummary = "Encrypted DoH/DoT queries only for domains matching Smart DNS rules",
            purpose = "Resolve AI and social domains without routing bulk media traffic through a third-party tunnel",
            dataDisclosed = "Only hostnames of domains matched by Smart DNS rules; no traffic payloads",
            consentMode = OutboundConsentMode.OPT_OUT_DEFAULT_ON,
            revocationEffect = "Disables Smart DNS providers in runtime policy and falls back to primary DoH/direct",
        ),
    )
}
