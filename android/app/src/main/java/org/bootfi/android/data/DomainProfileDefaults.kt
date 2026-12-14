package org.bootfi.android.data

import org.bootfi.android.model.DomainDnsPolicy
import org.bootfi.android.model.DomainProbeSpec
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.SmartDnsProtocol
import org.bootfi.android.model.SmartDnsProvider

/**
 * Built-in out-of-the-box catalog of 18 Smart DNS providers and 3 domain-based service profiles:
 * Base Pack (YouTube/Telegram/Discord/WhatsApp), Social Networks, and AI Services — all enabled by default.
 */
object DomainProfileDefaults {
    const val PACK_BASE_ID = "pack_base"
    const val PACK_SOCIAL_ID = "pack_social"
    const val PACK_AI_ID = "pack_ai"

    fun defaultSmartDnsCatalog(): List<SmartDnsProvider> = listOf(
        SmartDnsProvider("dns_ai_ru", "dns.dns-ai.ru", "dns.dns-ai.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("dagami_ru", "dns.dagami.ru", "dns.dagami.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("magicdns_ru", "dns.magicdns.ru", "dns.magicdns.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("zapret_moe", "dns.zapret.moe", "dns.zapret.moe", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("bezmezhau_com", "dns.bezmezhau.com", "dns.bezmezhau.com", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("eu_geohide_ru", "eu.geohide.ru", "eu.geohide.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("dns_geohide_ru", "dns.geohide.ru", "dns.geohide.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("malw_link", "dns.malw.link", "dns.malw.link", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider(
            "cf_gw_5u35",
            "5u35p8m9i7.cloudflare-gateway.com",
            "5u35p8m9i7.cloudflare-gateway.com",
            443,
            "/dns-query",
            SmartDnsProtocol.DOH,
        ),
        SmartDnsProvider("astracat_ru", "dns.astracat.ru", "dns.astracat.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("dot_astracat_ru", "dot.dns.astracat.ru", "dot.dns.astracat.ru", 853, "", SmartDnsProtocol.DOT),
        SmartDnsProvider("astracat_network", "dns.astracat.network", "dns.astracat.network", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("mafioznik_xyz", "dns.mafioznik.xyz", "dns.mafioznik.xyz", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("dns2_mafioznik_xyz", "dns2.mafioznik.xyz", "dns2.mafioznik.xyz", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("webshiftvpn_ru", "d.webshiftvpn.ru", "d.webshiftvpn.ru", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("wlrus_cfd", "dns.wlrus.cfd", "dns.wlrus.cfd", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("free_shecan_ir", "free.shecan.ir", "free.shecan.ir", 443, "/dns-query", SmartDnsProtocol.DOH),
        SmartDnsProvider("pro_shecan_ir", "pro.shecan.ir", "pro.shecan.ir", 443, "/dns-query", SmartDnsProtocol.DOH),
    )

    fun defaultDomainProfiles(): List<DomainProfileConfig> = listOf(
        basePackProfile(),
        socialPackProfile(),
        aiPackProfile(),
    )

    fun basePackProfile(): DomainProfileConfig = DomainProfileConfig(
        id = PACK_BASE_ID,
        name = "Base Pack",
        description = "YouTube, Telegram, Discord, WhatsApp",
        enabled = true,
        builtin = true,
        strategyChain = listOf(
            DomainStrategyMethod.DIRECT,
            DomainStrategyMethod.DPI_DESYNC,
            DomainStrategyMethod.TELEGRAM_WS,
            DomainStrategyMethod.USER_PROXY,
            DomainStrategyMethod.WSS_RELAY,
            DomainStrategyMethod.SMART_DNS_WITH_DESYNC,
        ),
        rules = listOf(
            DomainServiceRule(
                id = "youtube",
                label = "YouTube",
                enabled = true,
                domains = listOf(
                    "youtube.com",
                    "*.youtube.com",
                    "youtu.be",
                    "ytimg.com",
                    "*.ytimg.com",
                    "googlevideo.com",
                    "*.googlevideo.com",
                    "ggpht.com",
                    "*.ggpht.com",
                    "youtubei.googleapis.com",
                ),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.youtube.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302, 403),
                        checkBody20kb = true,
                        checkQuic = true,
                    ),
                    DomainProbeSpec(
                        host = "i.ytimg.com",
                        httpPath = "/vi/dQw4w9WgXcQ/hqdefault.jpg",
                        okHttpStatuses = listOf(200, 304, 404),
                        checkBody20kb = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "telegram",
                label = "Telegram",
                enabled = true,
                domains = listOf(
                    "t.me",
                    "*.t.me",
                    "telegram.org",
                    "*.telegram.org",
                    "telegram.me",
                    "telegra.ph",
                    "telesco.pe",
                    "*.web.telegram.org",
                ),
                cidrs = listOf(
                    "149.154.160.0/20",
                    "91.108.4.0/22",
                    "91.108.8.0/22",
                    "91.108.12.0/22",
                    "91.108.16.0/22",
                    "91.108.20.0/22",
                    "91.108.56.0/22",
                    "91.105.192.0/23",
                    "185.76.151.0/24",
                    "2001:b28:f23d::/48",
                    "2001:b28:f23f::/48",
                    "2001:67c:4e8::/48",
                ),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                telegramWsBridge = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "149.154.167.50",
                        port = 443,
                        isTls = false,
                    ),
                    DomainProbeSpec(
                        host = "web.telegram.org",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                    ),
                ),
            ),
            DomainServiceRule(
                id = "discord",
                label = "Discord",
                enabled = true,
                domains = listOf(
                    "discord.com",
                    "*.discord.com",
                    "discordapp.com",
                    "*.discordapp.com",
                    "discord.gg",
                    "discord.media",
                    "*.discord.media",
                    "cdn.discordapp.com",
                    "gateway.discord.gg",
                ),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                blockQuic443 = true,
                udpVoiceCompat = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "discord.com",
                        httpPath = "/api/v9/experiments",
                        okHttpStatuses = listOf(200, 301, 302, 401, 403),
                        checkQuic = true,
                    ),
                    DomainProbeSpec(
                        host = "gateway.discord.gg",
                        httpPath = "/",
                        checkWsUpgrade = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "whatsapp",
                label = "WhatsApp",
                enabled = true,
                domains = listOf(
                    "whatsapp.com",
                    "*.whatsapp.com",
                    "whatsapp.net",
                    "*.whatsapp.net",
                    "wa.me",
                ),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                udpVoiceCompat = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "web.whatsapp.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                    ),
                ),
            ),
        ),
    )

    fun socialPackProfile(): DomainProfileConfig = DomainProfileConfig(
        id = PACK_SOCIAL_ID,
        name = "Соцсети",
        description = "Instagram, Facebook, Threads, X, Signal, Viber",
        enabled = true,
        builtin = true,
        strategyChain = listOf(
            DomainStrategyMethod.DIRECT,
            DomainStrategyMethod.DPI_DESYNC,
            DomainStrategyMethod.SMART_DNS_WITH_DESYNC,
            DomainStrategyMethod.USER_PROXY,
            DomainStrategyMethod.WSS_RELAY,
        ),
        rules = listOf(
            DomainServiceRule(
                id = "instagram",
                label = "Instagram",
                enabled = true,
                domains = listOf(
                    "instagram.com",
                    "*.instagram.com",
                    "cdninstagram.com",
                    "*.cdninstagram.com",
                    "ig.me",
                ),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.instagram.com",
                        httpPath = "/accounts/login/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                        checkQuic = true,
                    ),
                    DomainProbeSpec(
                        host = "i.instagram.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 302, 400, 403),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "facebook",
                label = "Facebook & Messenger",
                enabled = true,
                domains = listOf(
                    "facebook.com",
                    "*.facebook.com",
                    "fb.com",
                    "fbcdn.net",
                    "*.fbcdn.net",
                    "messenger.com",
                    "*.messenger.com",
                ),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.facebook.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "threads",
                label = "Threads",
                enabled = true,
                domains = listOf("threads.net", "*.threads.net", "threads.com", "*.threads.com"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.threads.net",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "twitter_x",
                label = "X (Twitter)",
                enabled = true,
                domains = listOf("x.com", "*.x.com", "twitter.com", "*.twitter.com", "twimg.com", "*.twimg.com", "t.co"),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "x.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302, 403),
                    ),
                ),
            ),
            DomainServiceRule(
                id = "signal",
                label = "Signal",
                enabled = true,
                domains = listOf("signal.org", "*.signal.org", "whispersystems.org", "*.whispersystems.org"),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                probes = listOf(
                    DomainProbeSpec(
                        host = "chat.signal.org",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 401, 403, 404),
                    ),
                ),
            ),
            DomainServiceRule(
                id = "viber",
                label = "Viber",
                enabled = true,
                domains = listOf("viber.com", "*.viber.com"),
                dnsPolicy = DomainDnsPolicy.CleanDoh,
                udpVoiceCompat = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.viber.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                    ),
                ),
            ),
        ),
    )

    fun aiPackProfile(): DomainProfileConfig = DomainProfileConfig(
        id = PACK_AI_ID,
        name = "ИИ-сервисы",
        description = "ChatGPT, Claude, Google AI, Meta AI, Grok, Perplexity, Copilot",
        enabled = true,
        builtin = true,
        strategyChain = listOf(
            DomainStrategyMethod.DIRECT,
            DomainStrategyMethod.SMART_DNS,
            DomainStrategyMethod.SMART_DNS_WITH_DESYNC,
            DomainStrategyMethod.DPI_DESYNC,
            DomainStrategyMethod.USER_PROXY,
            DomainStrategyMethod.WSS_RELAY,
        ),
        rules = listOf(
            DomainServiceRule(
                id = "chatgpt",
                label = "ChatGPT / OpenAI",
                enabled = true,
                domains = listOf(
                    "chatgpt.com",
                    "*.chatgpt.com",
                    "openai.com",
                    "*.openai.com",
                    "oaistatic.com",
                    "*.oaistatic.com",
                    "oaiusercontent.com",
                    "*.oaiusercontent.com",
                    "auth0.openai.com",
                ),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "api.openai.com",
                        httpPath = "/v1/models",
                        okHttpStatuses = listOf(200, 401),
                        checkGeoBlock = true,
                    ),
                    DomainProbeSpec(
                        host = "chatgpt.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "claude",
                label = "Claude / Anthropic",
                enabled = true,
                domains = listOf("claude.ai", "*.claude.ai", "anthropic.com", "*.anthropic.com"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "api.anthropic.com",
                        httpPath = "/v1/messages",
                        okHttpStatuses = listOf(200, 400, 401, 405),
                        checkGeoBlock = true,
                    ),
                    DomainProbeSpec(
                        host = "claude.ai",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "google_ai",
                label = "Google AI / Gemini",
                enabled = true,
                domains = listOf(
                    "gemini.google.com",
                    "aistudio.google.com",
                    "generativelanguage.googleapis.com",
                    "alkalimakersuite-pa.clients6.google.com",
                    "notebooklm.google.com",
                    "aisandbox-pa.googleapis.com",
                ),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "generativelanguage.googleapis.com",
                        httpPath = "/v1beta/models",
                        okHttpStatuses = listOf(200, 400, 403),
                        geoBlockMarkers = listOf("location is not supported", "not available in your country"),
                        checkGeoBlock = true,
                    ),
                    DomainProbeSpec(
                        host = "gemini.google.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "meta_ai",
                label = "Meta AI",
                enabled = true,
                domains = listOf("meta.ai", "*.meta.ai"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.meta.ai",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        geoBlockMarkers = listOf("meta ai isn't available yet", "not available yet in your country"),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "grok",
                label = "Grok (xAI)",
                enabled = true,
                domains = listOf("grok.com", "*.grok.com", "x.ai", "*.x.ai", "api.x.ai"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "grok.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "perplexity",
                label = "Perplexity",
                enabled = true,
                domains = listOf("perplexity.ai", "*.perplexity.ai"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                blockQuic443 = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "www.perplexity.ai",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
            DomainServiceRule(
                id = "copilot",
                label = "Microsoft Copilot",
                enabled = true,
                domains = listOf("copilot.microsoft.com", "sydney.bing.com", "edgeservices.bing.com"),
                dnsPolicy = DomainDnsPolicy.SmartDns(),
                probes = listOf(
                    DomainProbeSpec(
                        host = "copilot.microsoft.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkGeoBlock = true,
                    ),
                ),
            ),
        ),
    )

    fun seedDefaultsIfEmpty(profile: org.bootfi.android.model.ProfileConfig): org.bootfi.android.model.ProfileConfig {
        val nextCatalog = if (profile.smartDnsCatalog.isEmpty()) defaultSmartDnsCatalog() else profile.smartDnsCatalog
        val nextProfiles = if (profile.domainProfiles.isEmpty()) defaultDomainProfiles() else profile.domainProfiles
        return if (nextCatalog === profile.smartDnsCatalog && nextProfiles === profile.domainProfiles) {
            profile
        } else {
            profile.copy(
                domainProfiles = nextProfiles,
                smartDnsCatalog = nextCatalog,
            )
        }
    }
}
