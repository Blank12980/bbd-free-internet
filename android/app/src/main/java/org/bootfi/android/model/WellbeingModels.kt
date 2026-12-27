package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class WellbeingPeriod {
    TODAY,
    DAYS_7,
    DAYS_30,
    CUSTOM,
}

@Serializable
enum class WellbeingTab {
    OVERVIEW,
    APPS,
    SITES,
    SETTINGS,
}

@Serializable
enum class WellbeingSortOrder {
    DURATION_DESC,
    VISITS_DESC,
    ALPHA_ASC,
}

@Serializable
enum class AppCategory(val labelRu: String, val labelEn: String) {
    SOCIAL("Соцсети", "Social"),
    VIDEO("Видео и медиа", "Video & Media"),
    BROWSER("Браузеры", "Browsers"),
    MESSAGING("Мессенджеры", "Messaging"),
    GAMES("Игры", "Games"),
    PRODUCTIVITY("Работа и утилиты", "Productivity"),
    SYSTEM("Система", "System"),
    OTHER("Другое", "Other");

    fun label(isRussian: Boolean): String = if (isRussian) labelRu else labelEn

    companion object {
        fun classify(packageName: String, isSystemApp: Boolean = false): AppCategory {
            val p = packageName.lowercase()
            return when {
                p.contains("chrome") || p.contains("firefox") || p.contains("fenix") ||
                    p.contains("opera") || p.contains("brave") || p.contains("emmx") ||
                    p.contains("yandex.browser") || p.contains("sbrowser") || p.contains("vivaldi") ||
                    p.contains("duckduckgo") || p.contains("cromite") || p.contains("vanadium") ||
                    p.contains("kiwi") -> BROWSER
                p.contains("telegram") || p.contains("whatsapp") || p.contains("signal") ||
                    p.contains("viber") || p.contains("discord") || p.contains("slack") ||
                    p.contains("messages") || p.contains("messenger") || p.contains("skype") ||
                    p.contains("element") || p.contains("threema") -> MESSAGING
                p.contains("youtube") || p.contains("netflix") || p.contains("twitch") ||
                    p.contains("spotify") || p.contains("kinopoisk") || p.contains("rutube") ||
                    p.contains("vlc") || p.contains("mxtech") || p.contains("music") ||
                    p.contains("tiktok") || p.contains("plex") -> VIDEO
                p.contains("instagram") || p.contains("vkontakte") || p.contains("twitter") ||
                    p.contains("reddit") || p.contains("facebook") || p.contains("linkedin") ||
                    p.contains("threads") || p.contains("snapchat") || p.contains("pinterest") ||
                    p.contains("ok.android") -> SOCIAL
                p.contains("game") || p.contains("minecraft") || p.contains("roblox") ||
                    p.contains("supercell") || p.contains("genshin") || p.contains("pubg") ||
                    p.contains("brawlstars") || p.contains("unity") || p.contains("steam") -> GAMES
                p.contains("docs") || p.contains("sheets") || p.contains("notion") ||
                    p.contains("obsidian") || p.contains("office") || p.contains("word") ||
                    p.contains("excel") || p.contains("calendar") || p.contains("mail") ||
                    p.contains("gmail") || p.contains("keep") || p.contains("todo") ||
                    p.contains("github") || p.contains("termux") || p.contains("vscode") -> PRODUCTIVITY
                isSystemApp || p.startsWith("com.android.settings") ||
                    p.startsWith("com.android.systemui") -> SYSTEM
                else -> OTHER
            }
        }
    }
}

@Serializable
data class VpnSiteVisitDto(
    val domain: String,
    @SerialName("root_domain")
    val rootDomain: String = "",
    @SerialName("app_pkg")
    val appPkg: String? = null,
    val source: String = "dns",
    val visits: Long = 1L,
    @SerialName("active_secs")
    val activeSecs: Long = 0L,
    @SerialName("first_seen_ms")
    val firstSeenMs: Long = 0L,
    @SerialName("last_seen_ms")
    val lastSeenMs: Long = 0L,
)

@Serializable
data class WellbeingAppDailyEntry(
    val dayKey: String,
    val packageName: String,
    val label: String,
    val category: AppCategory = AppCategory.OTHER,
    val isSystemApp: Boolean = false,
    val foregroundMs: Long = 0L,
    val launches: Int = 0,
    val hourlyMs: List<Long> = List(24) { 0L },
    val lastUsedMs: Long = 0L,
)

@Serializable
data class WellbeingSiteDailyEntry(
    val dayKey: String,
    val domain: String,
    val rootDomain: String,
    val appPkg: String = "",
    val visits: Long = 0L,
    val activeSecs: Long = 0L,
    val sources: Set<String> = emptySet(),
    val hourlyVisits: List<Long> = List(24) { 0L },
    val lastSeenMs: Long = 0L,
)

@Serializable
data class WellbeingSettings(
    val retentionDays: Int = 30,
    val excludedPackages: Set<String> = emptySet(),
    val excludedDomains: Set<String> = emptySet(),
    val groupByRootDomain: Boolean = true,
    val showHomeCard: Boolean = true,
    val hideSystemApps: Boolean = true,
    val dailyGoalMinutes: Int = 180,
)

data class WellbeingPermissionStatus(
    val hasUsageAccess: Boolean = false,
    val hasAccessibilityEnabled: Boolean = false,
    val vpnActive: Boolean = false,
)

data class WellbeingAppSummary(
    val packageName: String,
    val label: String,
    val category: AppCategory,
    val foregroundMs: Long,
    val launches: Int,
    val shareFraction: Float,
    val hourlyMs: List<Long>,
    val dailyMs: List<Pair<String, Long>>,
    val lastUsedMs: Long,
)

data class WellbeingSiteSummary(
    val displayDomain: String,
    val rootDomain: String,
    val subdomains: List<String>,
    val visits: Long,
    val activeSecs: Long,
    val shareFraction: Float,
    val sources: Set<String>,
    val topAppPkg: String?,
    val hourlyVisits: List<Long>,
    val dailyVisits: List<Pair<String, Long>>,
    val lastSeenMs: Long,
)

data class WellbeingUiSnapshot(
    val period: WellbeingPeriod = WellbeingPeriod.TODAY,
    val startDayKey: String = "",
    val endDayKey: String = "",
    val totalAppMs: Long = 0L,
    val totalLaunches: Int = 0,
    val totalSiteVisits: Long = 0L,
    val totalSiteActiveSecs: Long = 0L,
    val uniqueSitesCount: Int = 0,
    val peakHour: Int? = null,
    val goalProgressFraction: Float = 0f,
    val dailySeries: List<Pair<String, Long>> = emptyList(),
    val hourlyTotalsMs: List<Long> = List(24) { 0L },
    val categoryTotalsMs: List<Pair<AppCategory, Long>> = emptyList(),
    val apps: List<WellbeingAppSummary> = emptyList(),
    val sites: List<WellbeingSiteSummary> = emptyList(),
    val availableAppsCount: Int = 0,
)
