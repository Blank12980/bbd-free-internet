package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import org.bootfi.android.model.AppCategory
import org.bootfi.android.model.VpnSiteVisitDto
import org.bootfi.android.model.WellbeingAppDailyEntry
import org.bootfi.android.model.WellbeingAppSummary
import org.bootfi.android.model.WellbeingPeriod
import org.bootfi.android.model.WellbeingSettings
import org.bootfi.android.model.WellbeingSiteDailyEntry
import org.bootfi.android.model.WellbeingSiteSummary
import org.bootfi.android.model.WellbeingSortOrder
import org.bootfi.android.model.WellbeingUiSnapshot
import java.net.URI
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

class WellbeingStore(private val storage: ProfileStorage) {
    private val lock = Any()
    private val browserDebounceMs = HashMap<String, Long>()
    private val browserLastActiveMs = HashMap<String, Long>()
    private var zoneId: ZoneId = ZoneId.systemDefault()

    @Volatile
    private var cachedSettings: WellbeingSettings? = null

    fun setZoneIdForTests(zone: ZoneId) {
        synchronized(lock) { zoneId = zone }
    }

    fun getSettings(): WellbeingSettings = cachedSettings ?: synchronized(lock) {
        cachedSettings ?: decodeSettings().also { cachedSettings = it }
    }

    fun updateSettings(transform: (WellbeingSettings) -> WellbeingSettings): WellbeingSettings =
        synchronized(lock) {
            val next = transform(decodeSettings()).let { s ->
                s.copy(
                    retentionDays = s.retentionDays.coerceIn(7, 90),
                    dailyGoalMinutes = s.dailyGoalMinutes.coerceIn(15, 720),
                )
            }
            storage.putString(KEY_SETTINGS, BootfiJson.encodeToString(next))
            cachedSettings = next
            pruneOldDataLocked(System.currentTimeMillis(), next.retentionDays)
            next
        }

    fun ingestVpnSiteVisits(records: List<VpnSiteVisitDto>, nowMs: Long = System.currentTimeMillis()) {
        if (records.isEmpty()) return
        synchronized(lock) {
            val settings = decodeSettings()
            val sites = decodeSites().toMutableList()
            val index = HashMap<String, Int>(sites.size * 2)
            sites.forEachIndexed { idx, e -> index[siteKey(e.dayKey, e.domain, e.appPkg)] = idx }

            var changed = false
            for (rec in records) {
                val domain = normalizeHost(rec.domain) ?: continue
                val appPkg = rec.appPkg?.trim().orEmpty().takeUnless { it == "unknown" }.orEmpty()
                if (isExcluded(domain, appPkg, settings)) continue
                val ts = if (rec.lastSeenMs > 0L) rec.lastSeenMs else nowMs
                val dt = Instant.ofEpochMilli(ts).atZone(zoneId)
                val dayKey = dt.toLocalDate().format(DAY_FMT)
                val hour = dt.hour.coerceIn(0, 23)
                val root = rec.rootDomain.takeIf { it.isNotBlank() }?.let(::normalizeHost)
                    ?: extractRootDomain(domain)
                val key = siteKey(dayKey, domain, appPkg)
                val srcTag = mapVpnSource(rec.source)
                val existingIdx = index[key]
                if (existingIdx != null) {
                    val old = sites[existingIdx]
                    val hrs = old.hourlyVisits.toMutableSize24()
                    hrs[hour] = hrs[hour] + rec.visits.coerceAtLeast(1L)
                    sites[existingIdx] = old.copy(
                        visits = old.visits + rec.visits.coerceAtLeast(1L),
                        activeSecs = old.activeSecs + rec.activeSecs.coerceAtLeast(0L),
                        sources = old.sources + srcTag,
                        hourlyVisits = hrs,
                        lastSeenMs = maxOf(old.lastSeenMs, ts),
                    )
                } else {
                    val hrs = MutableList(24) { 0L }
                    hrs[hour] = rec.visits.coerceAtLeast(1L)
                    index[key] = sites.size
                    sites.add(
                        WellbeingSiteDailyEntry(
                            dayKey = dayKey,
                            domain = domain,
                            rootDomain = root,
                            appPkg = appPkg,
                            visits = rec.visits.coerceAtLeast(1L),
                            activeSecs = rec.activeSecs.coerceAtLeast(0L),
                            sources = setOf(srcTag),
                            hourlyVisits = hrs,
                            lastSeenMs = ts,
                        ),
                    )
                }
                changed = true
            }
            if (changed) {
                val pruned = pruneSites(capSitesPerDay(sites), nowMs, settings.retentionDays)
                storage.putString(KEY_SITES, BootfiJson.encodeToString(pruned))
            }
        }
    }

    fun ingestBrowserVisit(
        rawAddressBarText: String,
        browserPackage: String,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        val domain = extractHostFromAddressBar(rawAddressBarText) ?: return false
        val appPkg = browserPackage.trim()
        synchronized(lock) {
            val settings = decodeSettings()
            if (isExcluded(domain, appPkg, settings)) return false
            val debounceKey = "$appPkg|$domain"
            val prevDebounce = browserDebounceMs[debounceKey]
            if (prevDebounce != null && nowMs - prevDebounce < BROWSER_DEBOUNCE_MS) {
                return false
            }
            browserDebounceMs[debounceKey] = nowMs
            val prevActive = browserLastActiveMs[debounceKey]
            browserLastActiveMs[debounceKey] = nowMs
            val activeDeltaSecs = if (prevActive != null && nowMs > prevActive && nowMs - prevActive <= MAX_BROWSER_GAP_MS) {
                (nowMs - prevActive) / 1_000L
            } else {
                0L
            }

            val dt = Instant.ofEpochMilli(nowMs).atZone(zoneId)
            val dayKey = dt.toLocalDate().format(DAY_FMT)
            val hour = dt.hour.coerceIn(0, 23)
            val root = extractRootDomain(domain)
            val sites = decodeSites().toMutableList()
            val idx = sites.indexOfFirst { it.dayKey == dayKey && it.domain == domain && it.appPkg == appPkg }
            if (idx >= 0) {
                val old = sites[idx]
                val hrs = old.hourlyVisits.toMutableSize24()
                hrs[hour] = hrs[hour] + 1L
                sites[idx] = old.copy(
                    visits = old.visits + 1L,
                    activeSecs = old.activeSecs + activeDeltaSecs,
                    sources = old.sources + SOURCE_BROWSER_BAR,
                    hourlyVisits = hrs,
                    lastSeenMs = maxOf(old.lastSeenMs, nowMs),
                )
            } else {
                val hrs = MutableList(24) { 0L }
                hrs[hour] = 1L
                sites.add(
                    WellbeingSiteDailyEntry(
                        dayKey = dayKey,
                        domain = domain,
                        rootDomain = root,
                        appPkg = appPkg,
                        visits = 1L,
                        activeSecs = activeDeltaSecs,
                        sources = setOf(SOURCE_BROWSER_BAR),
                        hourlyVisits = hrs,
                        lastSeenMs = nowMs,
                    ),
                )
            }
            val pruned = pruneSites(capSitesPerDay(sites), nowMs, settings.retentionDays)
            storage.putString(KEY_SITES, BootfiJson.encodeToString(pruned))
            return true
        }
    }

    fun saveAppUsageDays(
        dayEntries: List<WellbeingAppDailyEntry>,
        nowMs: Long = System.currentTimeMillis(),
    ) {
        if (dayEntries.isEmpty()) return
        synchronized(lock) {
            val settings = decodeSettings()
            val existing = decodeApps().toMutableList()
            val byKey = HashMap<String, Int>(existing.size * 2)
            existing.forEachIndexed { i, e -> byKey["${e.dayKey}|${e.packageName}"] = i }

            for (entry in dayEntries) {
                if (entry.packageName in settings.excludedPackages) continue
                val key = "${entry.dayKey}|${entry.packageName}"
                val normalized = entry.copy(hourlyMs = entry.hourlyMs.ensureSize24())
                val idx = byKey[key]
                if (idx != null) {
                    val prev = existing[idx]
                    // Preserve whichever reading covers more foreground time for the same day.
                    if (normalized.foregroundMs >= prev.foregroundMs || normalized.launches > prev.launches) {
                        existing[idx] = normalized
                    }
                } else {
                    byKey[key] = existing.size
                    existing.add(normalized)
                }
            }
            val pruned = pruneApps(existing, nowMs, settings.retentionDays)
            storage.putString(KEY_APPS, BootfiJson.encodeToString(pruned))
        }
    }

    fun computeSnapshot(
        period: WellbeingPeriod,
        customStartDay: String? = null,
        customEndDay: String? = null,
        categoryFilter: AppCategory? = null,
        searchQuery: String = "",
        sortOrder: WellbeingSortOrder = WellbeingSortOrder.DURATION_DESC,
        nowMs: Long = System.currentTimeMillis(),
    ): WellbeingUiSnapshot = synchronized(lock) {
        val settings = decodeSettings()
        val today = Instant.ofEpochMilli(nowMs).atZone(zoneId).toLocalDate()
        val (startDate, endDate) = resolveDateRange(period, today, customStartDay, customEndDay)
        val startKey = startDate.format(DAY_FMT)
        val endKey = endDate.format(DAY_FMT)
        val q = searchQuery.trim().lowercase(Locale.ROOT)

        val appsInRange = decodeApps().filter { e ->
            e.dayKey in startKey..endKey &&
                e.packageName !in settings.excludedPackages &&
                (!settings.hideSystemApps || !e.isSystemApp)
        }
        val sitesInRange = decodeSites().filter { e ->
            e.dayKey in startKey..endKey && !isExcluded(e.domain, e.appPkg, settings)
        }

        val dailyMsMap = linkedMapOf<String, Long>()
        var cursor = startDate
        while (!cursor.isAfter(endDate) && dailyMsMap.size < 92) {
            dailyMsMap[cursor.format(DAY_FMT)] = 0L
            cursor = cursor.plusDays(1)
        }
        val hourlyTotals = LongArray(24)
        val categoryTotals = HashMap<AppCategory, Long>()
        val appAccum = HashMap<String, MutableAppAccum>()
        var totalAppMs = 0L
        var totalLaunches = 0

        for (e in appsInRange) {
            totalAppMs += e.foregroundMs
            totalLaunches += e.launches
            dailyMsMap[e.dayKey] = (dailyMsMap[e.dayKey] ?: 0L) + e.foregroundMs
            categoryTotals[e.category] = (categoryTotals[e.category] ?: 0L) + e.foregroundMs
            val hrs = e.hourlyMs.ensureSize24()
            val acc = appAccum.getOrPut(e.packageName) {
                MutableAppAccum(e.packageName, e.label, e.category)
            }
            acc.foregroundMs += e.foregroundMs
            acc.launches += e.launches
            acc.lastUsedMs = maxOf(acc.lastUsedMs, e.lastUsedMs)
            acc.dailyMs[e.dayKey] = (acc.dailyMs[e.dayKey] ?: 0L) + e.foregroundMs
            for (h in 0 until 24) {
                hourlyTotals[h] += hrs[h]
                acc.hourlyMs[h] += hrs[h]
            }
        }

        val allApps = appAccum.values
            .filter { acc ->
                (categoryFilter == null || acc.category == categoryFilter) &&
                    (q.isEmpty() || acc.label.lowercase(Locale.ROOT).contains(q) ||
                        acc.packageName.lowercase(Locale.ROOT).contains(q))
            }
            .map { acc ->
                WellbeingAppSummary(
                    packageName = acc.packageName,
                    label = acc.label,
                    category = acc.category,
                    foregroundMs = acc.foregroundMs,
                    launches = acc.launches,
                    shareFraction = if (totalAppMs > 0L) acc.foregroundMs.toFloat() / totalAppMs else 0f,
                    hourlyMs = acc.hourlyMs.toList(),
                    dailyMs = dailyMsMap.keys.map { d -> d to (acc.dailyMs[d] ?: 0L) },
                    lastUsedMs = acc.lastUsedMs,
                )
            }
            .let { list ->
                when (sortOrder) {
                    WellbeingSortOrder.DURATION_DESC -> list.sortedByDescending { it.foregroundMs }
                    WellbeingSortOrder.VISITS_DESC -> list.sortedByDescending { it.launches }
                    WellbeingSortOrder.ALPHA_ASC -> list.sortedBy { it.label.lowercase(Locale.ROOT) }
                }
            }

        val siteAccum = HashMap<String, MutableSiteAccum>()
        var totalSiteVisits = 0L
        var totalSiteActiveSecs = 0L
        val uniqueDomains = HashSet<String>()

        for (e in sitesInRange) {
            totalSiteVisits += e.visits
            totalSiteActiveSecs += e.activeSecs
            uniqueDomains.add(e.domain)
            val groupKey = if (settings.groupByRootDomain) e.rootDomain else e.domain
            val acc = siteAccum.getOrPut(groupKey) {
                MutableSiteAccum(groupKey, e.rootDomain)
            }
            acc.subdomains.add(e.domain)
            acc.visits += e.visits
            acc.activeSecs += e.activeSecs
            acc.sources.addAll(e.sources)
            acc.lastSeenMs = maxOf(acc.lastSeenMs, e.lastSeenMs)
            acc.dailyVisits[e.dayKey] = (acc.dailyVisits[e.dayKey] ?: 0L) + e.visits
            if (e.appPkg.isNotBlank()) {
                acc.appVisits[e.appPkg] = (acc.appVisits[e.appPkg] ?: 0L) + e.visits
            }
            val hrs = e.hourlyVisits.ensureSize24()
            for (h in 0 until 24) acc.hourlyVisits[h] += hrs[h]
        }

        val allSites = siteAccum.values
            .filter { acc ->
                q.isEmpty() || acc.displayDomain.contains(q) || acc.subdomains.any { it.contains(q) }
            }
            .map { acc ->
                WellbeingSiteSummary(
                    displayDomain = acc.displayDomain,
                    rootDomain = acc.rootDomain,
                    subdomains = acc.subdomains.sorted(),
                    visits = acc.visits,
                    activeSecs = acc.activeSecs,
                    shareFraction = if (totalSiteVisits > 0L) acc.visits.toFloat() / totalSiteVisits else 0f,
                    sources = acc.sources.toSet(),
                    topAppPkg = acc.appVisits.maxByOrNull { it.value }?.key,
                    hourlyVisits = acc.hourlyVisits.toList(),
                    dailyVisits = dailyMsMap.keys.map { d -> d to (acc.dailyVisits[d] ?: 0L) },
                    lastSeenMs = acc.lastSeenMs,
                )
            }
            .let { list ->
                when (sortOrder) {
                    WellbeingSortOrder.DURATION_DESC -> list.sortedWith(compareByDescending<WellbeingSiteSummary> { it.activeSecs }.thenByDescending { it.visits })
                    WellbeingSortOrder.VISITS_DESC -> list.sortedByDescending { it.visits }
                    WellbeingSortOrder.ALPHA_ASC -> list.sortedBy { it.displayDomain }
                }
            }

        val peakHour = hourlyTotals.indices.maxByOrNull { hourlyTotals[it] }?.takeIf { hourlyTotals[it] > 0L }
        val daysCount = dailyMsMap.size.coerceAtLeast(1)
        val goalMs = settings.dailyGoalMinutes * 60_000L * daysCount
        val goalFraction = if (goalMs > 0L) (totalAppMs.toFloat() / goalMs).coerceIn(0f, 1.5f) else 0f

        WellbeingUiSnapshot(
            period = period,
            startDayKey = startKey,
            endDayKey = endKey,
            totalAppMs = totalAppMs,
            totalLaunches = totalLaunches,
            totalSiteVisits = totalSiteVisits,
            totalSiteActiveSecs = totalSiteActiveSecs,
            uniqueSitesCount = uniqueDomains.size,
            peakHour = peakHour,
            goalProgressFraction = goalFraction,
            dailySeries = dailyMsMap.entries.map { it.key to it.value },
            hourlyTotalsMs = hourlyTotals.toList(),
            categoryTotalsMs = categoryTotals.entries.sortedByDescending { it.value }.map { it.key to it.value },
            apps = allApps,
            sites = allSites,
            availableAppsCount = appAccum.size,
        )
    }

    fun exportJson(nowMs: Long = System.currentTimeMillis()): String = synchronized(lock) {
        val snap = computeSnapshot(WellbeingPeriod.DAYS_30, nowMs = nowMs)
        buildString {
            append("{\"exported_at_ms\":").append(nowMs)
            append(",\"total_app_ms\":").append(snap.totalAppMs)
            append(",\"total_site_visits\":").append(snap.totalSiteVisits)
            append(",\"apps\":").append(BootfiJson.encodeToString(decodeApps()))
            append(",\"sites\":").append(BootfiJson.encodeToString(decodeSites()))
            append('}')
        }
    }

    fun exportCsv(): String = synchronized(lock) {
        val sb = StringBuilder()
        sb.appendLine("type,day,name,category_or_root,app_pkg,duration_ms_or_secs,count,sources")
        for (a in decodeApps()) {
            sb.append("app,").append(csvCell(a.dayKey)).append(',')
                .append(csvCell(a.label)).append(',')
                .append(csvCell(a.category.name)).append(',')
                .append(csvCell(a.packageName)).append(',')
                .append(a.foregroundMs).append(',')
                .append(a.launches).append(',')
                .append("usage_stats\n")
        }
        for (s in decodeSites()) {
            sb.append("site,").append(csvCell(s.dayKey)).append(',')
                .append(csvCell(s.domain)).append(',')
                .append(csvCell(s.rootDomain)).append(',')
                .append(csvCell(s.appPkg)).append(',')
                .append(s.activeSecs).append(',')
                .append(s.visits).append(',')
                .append(csvCell(s.sources.sorted().joinToString("|"))).append('\n')
        }
        sb.toString()
    }

    fun clearAllData() = synchronized(lock) {
        storage.remove(KEY_SITES)
        storage.remove(KEY_APPS)
        browserDebounceMs.clear()
        browserLastActiveMs.clear()
    }

    private fun decodeSettings(): WellbeingSettings {
        val raw = storage.getString(KEY_SETTINGS) ?: return WellbeingSettings()
        return runCatching { BootfiJson.decodeFromString<WellbeingSettings>(raw) }
            .getOrDefault(WellbeingSettings())
    }

    private fun decodeSites(): List<WellbeingSiteDailyEntry> {
        val raw = storage.getString(KEY_SITES) ?: return emptyList()
        return runCatching { BootfiJson.decodeFromString<List<WellbeingSiteDailyEntry>>(raw) }
            .getOrDefault(emptyList())
    }

    private fun decodeApps(): List<WellbeingAppDailyEntry> {
        val raw = storage.getString(KEY_APPS) ?: return emptyList()
        return runCatching { BootfiJson.decodeFromString<List<WellbeingAppDailyEntry>>(raw) }
            .getOrDefault(emptyList())
    }

    private fun pruneOldDataLocked(nowMs: Long, retentionDays: Int) {
        val sites = pruneSites(decodeSites(), nowMs, retentionDays)
        storage.putString(KEY_SITES, BootfiJson.encodeToString(sites))
        val apps = pruneApps(decodeApps(), nowMs, retentionDays)
        storage.putString(KEY_APPS, BootfiJson.encodeToString(apps))
    }

    private fun pruneSites(
        items: List<WellbeingSiteDailyEntry>,
        nowMs: Long,
        retentionDays: Int,
    ): List<WellbeingSiteDailyEntry> {
        val cutoff = Instant.ofEpochMilli(nowMs).atZone(zoneId).toLocalDate()
            .minusDays((retentionDays - 1).coerceAtLeast(0).toLong()).format(DAY_FMT)
        return items.filter { it.dayKey >= cutoff }
    }

    private fun pruneApps(
        items: List<WellbeingAppDailyEntry>,
        nowMs: Long,
        retentionDays: Int,
    ): List<WellbeingAppDailyEntry> {
        val cutoff = Instant.ofEpochMilli(nowMs).atZone(zoneId).toLocalDate()
            .minusDays((retentionDays - 1).coerceAtLeast(0).toLong()).format(DAY_FMT)
        return items.filter { it.dayKey >= cutoff }
    }

    private fun capSitesPerDay(items: List<WellbeingSiteDailyEntry>): List<WellbeingSiteDailyEntry> =
        items.groupBy { it.dayKey }.values.flatMap { dayList ->
            if (dayList.size <= MAX_SITES_PER_DAY) dayList
            else dayList.sortedByDescending { it.visits * 1000L + it.activeSecs }.take(MAX_SITES_PER_DAY)
        }

    private fun isExcluded(domain: String, appPkg: String, settings: WellbeingSettings): Boolean {
        if (appPkg.isNotBlank() && appPkg in settings.excludedPackages) return true
        val root = extractRootDomain(domain)
        return settings.excludedDomains.any { ex ->
            val clean = ex.trim().lowercase(Locale.ROOT).removePrefix("*.")
            clean.isNotEmpty() && (domain == clean || domain.endsWith(".$clean") || root == clean)
        }
    }

    private fun siteKey(dayKey: String, domain: String, appPkg: String): String =
        "$dayKey|$domain|$appPkg"

    private fun resolveDateRange(
        period: WellbeingPeriod,
        today: LocalDate,
        customStart: String?,
        customEnd: String?,
    ): Pair<LocalDate, LocalDate> = when (period) {
        WellbeingPeriod.TODAY -> today to today
        WellbeingPeriod.DAYS_7 -> today.minusDays(6) to today
        WellbeingPeriod.DAYS_30 -> today.minusDays(29) to today
        WellbeingPeriod.CUSTOM -> {
            val s = customStart?.let { runCatching { LocalDate.parse(it, DAY_FMT) }.getOrNull() } ?: today.minusDays(6)
            val e = customEnd?.let { runCatching { LocalDate.parse(it, DAY_FMT) }.getOrNull() } ?: today
            if (s.isAfter(e)) e to s else s to e
        }
    }

    private fun List<Long>.toMutableSize24(): MutableList<Long> =
        MutableList(24) { i -> if (i < size) this[i] else 0L }

    private fun List<Long>.ensureSize24(): List<Long> =
        if (size == 24) this else List(24) { i -> if (i < size) this[i] else 0L }

    private fun csvCell(raw: String): String {
        val safe = if (raw.isNotEmpty() && raw[0] in charArrayOf('=', '+', '-', '@', '\t', '\r')) {
            "'$raw"
        } else {
            raw
        }
        return "\"${safe.replace("\"", "\"\"")}\""
    }

    private class MutableAppAccum(
        val packageName: String,
        val label: String,
        val category: AppCategory,
    ) {
        var foregroundMs: Long = 0L
        var launches: Int = 0
        var lastUsedMs: Long = 0L
        val hourlyMs = LongArray(24)
        val dailyMs = HashMap<String, Long>()
    }

    private class MutableSiteAccum(
        val displayDomain: String,
        val rootDomain: String,
    ) {
        val subdomains = HashSet<String>()
        var visits: Long = 0L
        var activeSecs: Long = 0L
        val sources = HashSet<String>()
        val hourlyVisits = LongArray(24)
        val dailyVisits = HashMap<String, Long>()
        val appVisits = HashMap<String, Long>()
        var lastSeenMs: Long = 0L
    }

    companion object {
        const val KEY_SETTINGS = "wellbeing_settings_v1"
        const val KEY_SITES = "wellbeing_sites_v1"
        const val KEY_APPS = "wellbeing_apps_v1"
        const val BROWSER_DEBOUNCE_MS = 3_000L
        private const val MAX_BROWSER_GAP_MS = 120_000L
        private const val MAX_SITES_PER_DAY = 300
        const val SOURCE_BROWSER_BAR = "browser_bar"
        private val DAY_FMT: DateTimeFormatter = DateTimeFormatter.ISO_LOCAL_DATE

        private val TWO_PART_SUFFIXES = setOf(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
            "com.br", "com.cn", "net.cn", "org.cn", "co.in", "co.kr", "com.tr", "com.ru", "net.ru",
            "org.ru", "spb.ru", "msk.ru", "co.nz", "com.mx", "com.ua", "org.ua", "net.ua",
        )

        private val HOST_CHARS = Regex("^[a-z0-9._-]+$")
        private val IPV4_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

        fun extractHostFromAddressBar(rawText: String): String? {
            val trimmed = rawText.trim()
            if (trimmed.isEmpty() || trimmed.contains(' ') || trimmed.contains('\n')) return null
            val candidate = when {
                trimmed.startsWith("http://", ignoreCase = true) ||
                    trimmed.startsWith("https://", ignoreCase = true) -> {
                    runCatching { URI(trimmed).host }.getOrNull()
                }
                trimmed.contains("://") -> return null
                else -> trimmed.substringBefore('/').substringBefore('?').substringBefore('#')
                    .substringAfter('@').substringBefore(':')
            } ?: return null
            return normalizeHost(candidate)
        }

        fun normalizeHost(raw: String): String? {
            val clean = raw.trim().lowercase(Locale.ROOT).trimEnd('.')
            if (clean.isEmpty() || clean.length > 253 || !clean.contains('.')) return null
            if (clean.contains(':') || IPV4_REGEX.matches(clean)) return null
            if (!HOST_CHARS.matches(clean)) return null
            if (clean == "localhost" || clean.endsWith(".local") || clean.endsWith(".arpa") ||
                clean.endsWith(".internal") || clean.endsWith(".invalid") || clean.endsWith(".lan")
            ) {
                return null
            }
            return clean
        }

        fun extractRootDomain(domain: String): String {
            val parts = domain.split('.').filter { it.isNotEmpty() }
            if (parts.size <= 2) return parts.joinToString(".")
            val tail2 = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
            return if (tail2 in TWO_PART_SUFFIXES && parts.size >= 3) {
                "${parts[parts.size - 3]}.$tail2"
            } else {
                tail2
            }
        }

        private fun mapVpnSource(src: String): String = when (src.lowercase(Locale.ROOT)) {
            "dns" -> "vpn_dns"
            "tls_sni" -> "vpn_tls_sni"
            "quic_sni" -> "vpn_quic_sni"
            "http_host" -> "vpn_http_host"
            else -> "vpn_$src"
        }
    }
}
