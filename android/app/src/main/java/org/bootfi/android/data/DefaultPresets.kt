package org.bootfi.android.data

import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.QualityProfile
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.TcpDesyncMode

data class BuiltinPresetSpec(
    val id: String,
    val titleRu: String,
    val titleEn: String,
    val summaryRu: String,
    val summaryEn: String,
    val profile: ProfileConfig,
)

/**
 * Built-in proxy-free (no SOCKS5/HTTP/HTTPS) local compatibility configurations tailored for
 * YouTube, Telegram, Discord, WhatsApp, and optional browsers while keeping banking/local apps direct.
 */
object BootfiDefaultPresets {
    const val PRESET_SERVICES_ID = "preset_services_default"
    const val PRESET_BROWSERS_ID = "preset_services_browsers"
    const val PRESET_ALLOWLIST_ID = "preset_services_allowlist"
    const val PRESET_ALL_QUIC_ID = "preset_all_quic_v2"

    val YOUTUBE_PACKAGES = listOf(
        "com.google.android.youtube",
        "com.google.android.apps.youtube.music",
        "com.google.android.apps.youtube.kids",
        "com.google.android.youtube.tv",
        "app.revanced.android.youtube",
        "app.rvx.android.youtube",
    )

    val TELEGRAM_PACKAGES = listOf(
        "org.telegram.messenger",
        "org.telegram.messenger.web",
        "org.thunderdog.challegram",
        "tw.nekomimi.nekogram",
        "org.telegram.plus",
        "com.exteragram.messenger",
        "uz.unnarsx.cherrygram",
    )

    val DISCORD_PACKAGES = listOf(
        "com.discord",
    )

    val WHATSAPP_PACKAGES = listOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
    )

    val BROWSER_PACKAGES = listOf(
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.brave.browser",
        "com.opera.browser",
        "com.microsoft.emmx",
        "com.sec.android.app.sbrowser",
    )

    private fun quad9Doh(): DnsConfig.DoH = DnsConfig.DoH(
        url = "https://dns.quad9.net/dns-query",
        bootstrapIps = listOf("9.9.9.9", "149.112.112.112"),
    )

    private fun videoCompatNode(): NodeConfig = NodeConfig(
        id = "compat_video",
        name = "YouTube & Видео",
        enabled = true,
        priority = 10,
        kind = NodeKind.LocalCompat(
            tcpSplitPos = 2,
            tlsRecordSplit = true,
            udpDecoyCount = 2,
            quicUpgradeV2 = false,
            udplenPadding = 0,
            preferIpv4 = false,
            splitDelayMs = 2,
            blockQuic443 = true,
            udpVoiceCompat = false,
            httpHostMix = true,
            desyncMode = TcpDesyncMode.AUTO,
            fakeTtl = 6,
            telegramWsBridge = false,
        ),
    )

    private fun discordCompatNode(): NodeConfig = NodeConfig(
        id = "compat_discord",
        name = "Discord & Голос",
        enabled = true,
        priority = 20,
        kind = NodeKind.LocalCompat(
            tcpSplitPos = 2,
            tlsRecordSplit = true,
            udpDecoyCount = 4,
            quicUpgradeV2 = false,
            udplenPadding = 0,
            preferIpv4 = false,
            splitDelayMs = 2,
            blockQuic443 = true,
            udpVoiceCompat = true,
            httpHostMix = false,
            desyncMode = TcpDesyncMode.AUTO,
            fakeTtl = 6,
            telegramWsBridge = false,
        ),
    )

    private fun messengersCompatNode(): NodeConfig = NodeConfig(
        id = "compat_messengers",
        name = "Telegram & WhatsApp",
        enabled = true,
        priority = 30,
        kind = NodeKind.LocalCompat(
            tcpSplitPos = 3,
            tlsRecordSplit = true,
            udpDecoyCount = 4,
            quicUpgradeV2 = false,
            udplenPadding = 0,
            preferIpv4 = false,
            splitDelayMs = 1,
            blockQuic443 = true,
            udpVoiceCompat = true,
            httpHostMix = false,
            desyncMode = TcpDesyncMode.AUTO,
            fakeTtl = 6,
            telegramWsBridge = true,
        ),
    )

    private fun baseServiceAppRules(includeBrowsers: Boolean): Map<String, AppRule> {
        val rules = linkedMapOf<String, AppRule>()
        YOUTUBE_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(
                kind = AppRuleKind.MANDATORY_NODE,
                quality = QualityProfile.VIDEO,
                allowDirect = false,
                allowedNodes = listOf("compat_video"),
            )
        }
        DISCORD_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(
                kind = AppRuleKind.MANDATORY_NODE,
                quality = QualityProfile.VOICE,
                allowDirect = false,
                allowedNodes = listOf("compat_discord"),
            )
        }
        TELEGRAM_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(
                kind = AppRuleKind.MANDATORY_NODE,
                quality = QualityProfile.DEFAULT,
                allowDirect = false,
                allowedNodes = listOf("compat_messengers"),
            )
        }
        WHATSAPP_PACKAGES.forEach { pkg ->
            rules[pkg] = AppRule(
                kind = AppRuleKind.MANDATORY_NODE,
                quality = QualityProfile.VOICE,
                allowDirect = false,
                allowedNodes = listOf("compat_messengers"),
            )
        }
        if (includeBrowsers) {
            BROWSER_PACKAGES.forEach { pkg ->
                rules[pkg] = AppRule(
                    kind = AppRuleKind.MANDATORY_NODE,
                    quality = QualityProfile.DEFAULT,
                    allowDirect = false,
                    allowedNodes = listOf("compat_video"),
                )
            }
        }
        return rules
    }

    fun defaultServicesProfile(): ProfileConfig = ProfileConfig(
        schemaVersion = 1,
        profileId = PRESET_SERVICES_ID,
        name = "YouTube · Telegram · Discord · WhatsApp",
        revision = 1L,
        killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
        scope = ScopeConfig.AllApps,
        defaultRule = AppRule(
            kind = AppRuleKind.DIRECT_ONLY,
            quality = QualityProfile.DEFAULT,
            allowDirect = true,
            allowedNodes = emptyList(),
        ),
        appRules = baseServiceAppRules(includeBrowsers = false),
        nodes = listOf(
            videoCompatNode(),
            discordCompatNode(),
            messengersCompatNode(),
            NodeConfig.directDefault(),
        ),
        dns = quad9Doh(),
        lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
        captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
        mtu = MtuConfig(tunMtu = 1420, wireguardMtu = 1280),
        autoRouting = true,
        allowIpv6 = true,
        rulePrecedence = RulePrecedenceMode.APP_RULES_FIRST,
        domainProfiles = DomainProfileDefaults.defaultDomainProfiles(),
        smartDnsCatalog = DomainProfileDefaults.defaultSmartDnsCatalog(),
    )

    fun servicesAndBrowsersProfile(): ProfileConfig = ProfileConfig(
        schemaVersion = 1,
        profileId = PRESET_BROWSERS_ID,
        name = "Сервисы + Браузеры (локально)",
        revision = 1L,
        killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
        scope = ScopeConfig.AllApps,
        defaultRule = AppRule(
            kind = AppRuleKind.DIRECT_ONLY,
            quality = QualityProfile.DEFAULT,
            allowDirect = true,
            allowedNodes = emptyList(),
        ),
        appRules = baseServiceAppRules(includeBrowsers = true),
        nodes = listOf(
            videoCompatNode(),
            discordCompatNode(),
            messengersCompatNode(),
            NodeConfig.directDefault(),
        ),
        dns = quad9Doh(),
        lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
        captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
        mtu = MtuConfig(tunMtu = 1420, wireguardMtu = 1280),
        autoRouting = true,
        allowIpv6 = true,
        rulePrecedence = RulePrecedenceMode.APP_RULES_FIRST,
        domainProfiles = DomainProfileDefaults.defaultDomainProfiles(),
        smartDnsCatalog = DomainProfileDefaults.defaultSmartDnsCatalog(),
    )

    fun allAppsQuicV2Profile(): ProfileConfig = ProfileConfig(
        schemaVersion = 1,
        profileId = PRESET_ALL_QUIC_ID,
        name = "Все приложения · QUIC v2 + UDP",
        revision = 1L,
        killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
        scope = ScopeConfig.AllApps,
        defaultRule = AppRule(
            kind = AppRuleKind.MANDATORY_NODE,
            quality = QualityProfile.DEFAULT,
            allowDirect = false,
            allowedNodes = listOf("compat_global"),
        ),
        appRules = emptyMap(),
        nodes = listOf(
            NodeConfig(
                id = "compat_global",
                name = "Локальная совместимость (QUIC v2 + UDP)",
                enabled = true,
                priority = 10,
                kind = NodeKind.LocalCompat(
                    tcpSplitPos = 2,
                    tlsRecordSplit = true,
                    udpDecoyCount = 4,
                    quicUpgradeV2 = true,
                    udplenPadding = 64,
                    preferIpv4 = false,
                    splitDelayMs = 4,
                    blockQuic443 = false,
                    udpVoiceCompat = true,
                    httpHostMix = true,
                    desyncMode = TcpDesyncMode.AUTO,
                    fakeTtl = 6,
                    telegramWsBridge = true,
                ),
            ),
            NodeConfig.directDefault(),
        ),
        dns = quad9Doh(),
        lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
        captivePortalPolicy = CaptivePortalPolicy.BlockUntilUserAction,
        mtu = MtuConfig(tunMtu = 1420, wireguardMtu = 1280),
        autoRouting = true,
        allowIpv6 = true,
        rulePrecedence = RulePrecedenceMode.APP_RULES_FIRST,
        domainProfiles = DomainProfileDefaults.defaultDomainProfiles(),
        smartDnsCatalog = DomainProfileDefaults.defaultSmartDnsCatalog(),
    )

    fun servicesAllowListProfile(installedPackages: Set<String>? = null): ProfileConfig {
        val candidates = (YOUTUBE_PACKAGES + TELEGRAM_PACKAGES + DISCORD_PACKAGES + WHATSAPP_PACKAGES + BROWSER_PACKAGES)
            .toSet()
        val chosen = if (installedPackages != null) {
            candidates.intersect(installedPackages)
        } else {
            candidates
        }
        val scope = if (chosen.isNotEmpty()) {
            ScopeConfig.AllowList(chosen)
        } else {
            ScopeConfig.DenyList(BankingAppsCatalog.KNOWN_BANKING_PACKAGES)
        }
        return defaultServicesProfile().copy(
            profileId = PRESET_ALLOWLIST_ID,
            name = "Только сервисы (банки вне VPN)",
            scope = scope,
            appRules = baseServiceAppRules(includeBrowsers = true),
        )
    }

    fun allPresets(): List<BuiltinPresetSpec> = listOf(
        BuiltinPresetSpec(
            id = PRESET_SERVICES_ID,
            titleRu = "YouTube · Telegram · Discord · WhatsApp",
            titleEn = "YouTube · Telegram · Discord · WhatsApp",
            summaryRu = "SNI Split / Авто-desync + шлюз Telegram WS (149.154.167.220) + голос UDP + Quad9 DoH (банки напрямую)",
            summaryEn = "SNI Split / Auto-desync + Telegram WS gateway (149.154.167.220) + voice UDP + Quad9 DoH (other apps Direct)",
            profile = defaultServicesProfile(),
        ),
        BuiltinPresetSpec(
            id = PRESET_ALLOWLIST_ID,
            titleRu = "Только сервисы (банки вне VPN)",
            titleEn = "Only Selected Services (Banks outside VPN)",
            summaryRu = "AllowList: через VPN идут только YouTube, мессенджеры и браузеры. Банки и их клоны вообще не видят VPN.",
            summaryEn = "AllowList: only YouTube, messengers, and browsers enter VPN. Banking apps and clones stay completely outside.",
            profile = servicesAllowListProfile(),
        ),
        BuiltinPresetSpec(
            id = PRESET_BROWSERS_ID,
            titleRu = "Сервисы + Браузеры",
            titleEn = "Services + Browsers",
            summaryRu = "YouTube, Telegram, Discord, WhatsApp + Chrome, Firefox, Brave, Edge, Opera (без прокси)",
            summaryEn = "YouTube, Telegram, Discord, WhatsApp + Chrome, Firefox, Brave, Edge, Opera (no proxy)",
            profile = servicesAndBrowsersProfile(),
        ),
        BuiltinPresetSpec(
            id = PRESET_ALL_QUIC_ID,
            titleRu = "Все приложения · QUIC v2 + UDP",
            titleEn = "All Apps · QUIC v2 + UDP",
            summaryRu = "Усиленный SNI Split / авто-desync для всех приложений (QUIC v2 + TG WS + Quad9 DoH)",
            summaryEn = "Strong global SNI Split / auto-desync (QUIC v2 + TG WS + Quad9 DoH)",
            profile = allAppsQuicV2Profile(),
        ),
    )

    fun findById(id: String): BuiltinPresetSpec? = allPresets().firstOrNull { it.id == id }
}
