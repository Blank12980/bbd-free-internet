package org.bootfi.android.data

import org.bootfi.android.model.DomainDnsPolicy
import org.bootfi.android.model.DomainProbeSpec
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.SmartDnsProvider

/**
 * Built-in domain-based service profiles:
 * Base Pack (YouTube/Telegram/Discord/WhatsApp) enabled by default; Social Networks & AI Services
 * require at least one enabled external node (VPN/Proxy/WSS Relay).
 */
object DomainProfileDefaults {
    const val PACK_BASE_ID = "pack_base"
    const val PACK_SOCIAL_ID = "pack_social"
    const val PACK_AI_ID = "pack_ai"

    fun defaultSmartDnsCatalog(): List<SmartDnsProvider> = emptyList()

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
                    "jnn-pa.googleapis.com",
                    "youtubeembeddedplayer.googleapis.com",
                    "play.googleapis.com",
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
                        host = "youtubei.googleapis.com",
                        httpPath = "/generate_204",
                        okHttpStatuses = listOf(200, 204, 301, 302, 400, 403, 404),
                        checkBody20kb = false,
                    ),
                    DomainProbeSpec(
                        host = "i.ytimg.com",
                        httpPath = "/vi/dQw4w9WgXcQ/sddefault.jpg",
                        okHttpStatuses = listOf(200, 304, 404),
                        checkBody20kb = true,
                    ),
                    DomainProbeSpec(
                        host = "redirector.googlevideo.com",
                        httpPath = "/generate_204",
                        okHttpStatuses = listOf(200, 204, 301, 302, 303, 400, 403, 404),
                        checkBody20kb = false,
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
                        host = "kws2.web.telegram.org",
                        port = 443,
                        checkWsUpgrade = true,
                    ),
                    DomainProbeSpec(
                        host = "web.telegram.org",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkBody20kb = true,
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
                        host = "discord.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302, 403),
                        checkBody20kb = true,
                    ),
                    DomainProbeSpec(
                        host = "gateway.discord.gg",
                        httpPath = "/",
                        okHttpStatuses = listOf(101),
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
                blockQuic443 = true,
                udpVoiceCompat = true,
                probes = listOf(
                    DomainProbeSpec(
                        host = "g.whatsapp.net",
                        port = 443,
                        isTls = false,
                    ),
                    DomainProbeSpec(
                        host = "web.whatsapp.com",
                        httpPath = "/favicon.ico",
                        okHttpStatuses = listOf(200, 301, 302, 304, 400),
                    ),
                    DomainProbeSpec(
                        host = "mmg.whatsapp.net",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302, 400, 401, 403, 404, 405, 410),
                        checkQuic = true,
                    ),
                    DomainProbeSpec(
                        host = "www.whatsapp.com",
                        httpPath = "/",
                        okHttpStatuses = listOf(200, 301, 302),
                        checkBody20kb = true,
                    ),
                ),
            ),
        ),
    )

    fun socialPackProfile(): DomainProfileConfig = DomainProfileConfig(
        id = PACK_SOCIAL_ID,
        name = "Соцсети",
        description = "Instagram, Facebook, Threads, X, Signal, Viber",
        enabled = false,
        builtin = true,
        strategyChain = listOf(
            DomainStrategyMethod.DIRECT,
            DomainStrategyMethod.DPI_DESYNC,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
        enabled = false,
        builtin = true,
        strategyChain = listOf(
            DomainStrategyMethod.DIRECT,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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
                dnsPolicy = DomainDnsPolicy.CleanDoh,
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

    fun enforceExternalNodeGate(profile: ProfileConfig): ProfileConfig {
        if (profile.hasEnabledExternalNode()) return profile
        val updated = profile.domainProfiles.map { dp ->
            if (dp.id == PACK_BASE_ID || !dp.enabled) dp else dp.copy(enabled = false)
        }
        return if (updated == profile.domainProfiles) profile else profile.copy(domainProfiles = updated)
    }

    fun seedDefaultsIfEmpty(profile: ProfileConfig): ProfileConfig {
        val rawProfiles = if (profile.domainProfiles.isEmpty()) defaultDomainProfiles() else profile.domainProfiles
        val canonicalBase = basePackProfile()
        val sanitizedProfiles = rawProfiles.map { dp ->
            val filteredChain = dp.strategyChain.filterNot {
                it == DomainStrategyMethod.SMART_DNS || it == DomainStrategyMethod.SMART_DNS_WITH_DESYNC
            }
            val cleanedRules = dp.rules.map { r ->
                var nextRule = if (r.dnsPolicy is DomainDnsPolicy.SmartDns) {
                    r.copy(dnsPolicy = DomainDnsPolicy.CleanDoh)
                } else {
                    r
                }
                if (nextRule.action is DomainRouteAction.SmartDns) {
                    val dm = nextRule.action.desyncMode
                    nextRule = nextRule.copy(
                        action = if (dm != null) DomainRouteAction.DpiDesync(dm) else DomainRouteAction.Auto,
                    )
                }
                if (nextRule.resolvedBinding != null &&
                    (nextRule.resolvedBinding.method == DomainStrategyMethod.SMART_DNS ||
                        nextRule.resolvedBinding.method == DomainStrategyMethod.SMART_DNS_WITH_DESYNC)
                ) {
                    nextRule = nextRule.copy(resolvedBinding = null)
                }
                if (nextRule.resolvedByHost.values.any {
                        it.method == DomainStrategyMethod.SMART_DNS ||
                            it.method == DomainStrategyMethod.SMART_DNS_WITH_DESYNC
                    }
                ) {
                    nextRule = nextRule.copy(
                        resolvedByHost = nextRule.resolvedByHost.filterValues {
                            it.method != DomainStrategyMethod.SMART_DNS &&
                                it.method != DomainStrategyMethod.SMART_DNS_WITH_DESYNC
                        },
                    )
                }
                if (dp.id == PACK_BASE_ID && dp.builtin && nextRule.id == "youtube") {
                    val hasInnerTubeProbe = nextRule.probes.any { it.host == "youtubei.googleapis.com" }
                    val hasGooglevideoProbe = nextRule.probes.any { it.host.equals("redirector.googlevideo.com", ignoreCase = true) }
                    val hasLegacyHqThumb = nextRule.probes.any {
                        it.host.equals("i.ytimg.com", ignoreCase = true) && it.httpPath.endsWith("/hqdefault.jpg")
                    }
                    val missingYtDomains = listOf(
                        "jnn-pa.googleapis.com",
                        "youtubeembeddedplayer.googleapis.com",
                        "play.googleapis.com",
                    ).filter { d -> nextRule.domains.none { it.equals(d, ignoreCase = true) } }
                    if (!hasInnerTubeProbe || !hasGooglevideoProbe || hasLegacyHqThumb || missingYtDomains.isNotEmpty()) {
                        val updatedDomains = if (missingYtDomains.isEmpty()) {
                            nextRule.domains
                        } else {
                            nextRule.domains + missingYtDomains
                        }
                        val baseProbes = nextRule.probes.map { p ->
                            if (p.host.equals("i.ytimg.com", ignoreCase = true) && p.httpPath.endsWith("/hqdefault.jpg")) {
                                p.copy(httpPath = "/vi/dQw4w9WgXcQ/sddefault.jpg", checkBody20kb = true)
                            } else {
                                p
                            }
                        }.toMutableList()
                        if (!hasInnerTubeProbe) {
                            val ytApiProbe = DomainProbeSpec(
                                host = "youtubei.googleapis.com",
                                httpPath = "/generate_204",
                                okHttpStatuses = listOf(200, 204, 301, 302, 400, 403, 404),
                                checkBody20kb = false,
                            )
                            if (baseProbes.isEmpty()) {
                                baseProbes.addAll(canonicalBase.rules.first { it.id == "youtube" }.probes)
                            } else {
                                baseProbes.add(1, ytApiProbe)
                            }
                        }
                        if (!hasGooglevideoProbe) {
                            baseProbes.add(
                                DomainProbeSpec(
                                    host = "redirector.googlevideo.com",
                                    httpPath = "/generate_204",
                                    okHttpStatuses = listOf(200, 204, 301, 302, 303, 400, 403, 404),
                                    checkBody20kb = false,
                                ),
                            )
                        }
                        nextRule = nextRule.copy(domains = updatedDomains, probes = baseProbes)
                    }
                }
                if (dp.id == PACK_BASE_ID && dp.builtin && nextRule.id == "telegram") {
                    val hasWs2 = nextRule.probes.any { it.host == "kws2.web.telegram.org" && it.checkWsUpgrade }
                    if (!hasWs2) {
                        val defaultTgProbes = canonicalBase.rules.first { it.id == "telegram" }.probes
                        nextRule = nextRule.copy(probes = defaultTgProbes)
                    }
                }
                if (dp.id == PACK_BASE_ID && dp.builtin && nextRule.id == "discord") {
                    val hasLegacyGatewayProbe = nextRule.probes.any {
                        it.host == "gateway.discord.gg" && (!it.checkWsUpgrade || it.okHttpStatuses != listOf(101))
                    }
                    if (hasLegacyGatewayProbe) {
                        nextRule = nextRule.copy(
                            probes = nextRule.probes.map { p ->
                                if (p.host == "gateway.discord.gg") {
                                    p.copy(okHttpStatuses = listOf(101), checkWsUpgrade = true)
                                } else {
                                    p
                                }
                            },
                        )
                    }
                }
                if (dp.id == PACK_BASE_ID && dp.builtin && nextRule.id == "whatsapp") {
                    val canonicalWa = canonicalBase.rules.first { it.id == "whatsapp" }
                    val canonicalMmgStatuses = listOf(200, 301, 302, 400, 401, 403, 404, 405, 410)
                    val updatedProbes = nextRule.probes.map { p ->
                        if (p.host.equals("g.whatsapp.net", ignoreCase = true) && p.isTls) {
                            p.copy(isTls = false)
                        } else if (p.host == "web.whatsapp.com" && (p.httpPath == "/" || 400 !in p.okHttpStatuses)) {
                            p.copy(
                                httpPath = "/favicon.ico",
                                okHttpStatuses = listOf(200, 301, 302, 304, 400),
                            )
                        } else if (p.host.equals("mmg.whatsapp.net", ignoreCase = true) &&
                            (301 !in p.okHttpStatuses || 405 !in p.okHttpStatuses)
                        ) {
                            p.copy(okHttpStatuses = canonicalMmgStatuses)
                        } else {
                            p
                        }
                    }.toMutableList()
                    if (updatedProbes.none { it.host.equals("g.whatsapp.net", ignoreCase = true) }) {
                        canonicalWa.probes.firstOrNull { it.host == "g.whatsapp.net" }?.let { updatedProbes.add(0, it) }
                    }
                    if (updatedProbes.none { it.host.equals("mmg.whatsapp.net", ignoreCase = true) }) {
                        canonicalWa.probes.firstOrNull { it.host == "mmg.whatsapp.net" }?.let { updatedProbes.add(it) }
                    }
                    if (updatedProbes.none { it.host.equals("www.whatsapp.com", ignoreCase = true) }) {
                        canonicalWa.probes.firstOrNull { it.host == "www.whatsapp.com" }?.let { updatedProbes.add(it) }
                    }
                    if (updatedProbes != nextRule.probes) {
                        nextRule = nextRule.copy(
                            blockQuic443 = true,
                            probes = updatedProbes,
                        )
                    }
                }
                nextRule
            }
            dp.copy(strategyChain = filteredChain, rules = cleanedRules)
        }
        val intermediate = profile.copy(
            domainProfiles = sanitizedProfiles,
            smartDnsCatalog = emptyList(),
        )
        return enforceExternalNodeGate(intermediate)
    }
}
