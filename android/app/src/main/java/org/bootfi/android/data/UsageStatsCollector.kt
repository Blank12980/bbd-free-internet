package org.bootfi.android.data

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import org.bootfi.android.model.AppCategory
import org.bootfi.android.model.WellbeingAppDailyEntry
import org.bootfi.android.service.BootfiSiteAccessibilityService
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

object UsageStatsCollector {
    private val DAY_FMT: DateTimeFormatter = DateTimeFormatter.ISO_LOCAL_DATE

    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun isAccessibilityServiceEnabled(context: Context): Boolean {
        val enabled = runCatching {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            )
        }.getOrNull().orEmpty()
        val target = "${context.packageName}/${BootfiSiteAccessibilityService::class.java.name}"
        val shortTarget = "${context.packageName}/.service.BootfiSiteAccessibilityService"
        return enabled.split(':').any { entry ->
            entry.equals(target, ignoreCase = true) || entry.equals(shortTarget, ignoreCase = true)
        }
    }

    fun collectAppUsage(
        context: Context,
        startMs: Long,
        endMs: Long,
        zoneId: ZoneId = ZoneId.systemDefault(),
    ): List<WellbeingAppDailyEntry> {
        if (!hasUsageAccess(context) || endMs <= startMs) return emptyList()
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager ?: return emptyList()
        val pm = context.packageManager

        val labelCache = HashMap<String, Pair<String, Boolean>>()
        fun resolveApp(pkg: String): Pair<String, Boolean> = labelCache.getOrPut(pkg) {
            try {
                val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
                val label = pm.getApplicationLabel(ai).toString().ifBlank { pkg }
                val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                label to isSys
            } catch (_: Exception) {
                pkg to false
            }
        }

        val accum = HashMap<String, DayAppAccum>()
        val openSince = HashMap<String, Long>()
        val events = runCatching { usm.queryEvents(startMs, endMs) }.getOrNull()
        if (events != null) {
            val ev = UsageEvents.Event()
            while (events.hasNextEvent()) {
                events.getNextEvent(ev)
                val pkg = ev.packageName ?: continue
                val ts = ev.timeStamp.coerceIn(startMs, endMs)
                @Suppress("DEPRECATION")
                when (ev.eventType) {
                    UsageEvents.Event.ACTIVITY_RESUMED, UsageEvents.Event.MOVE_TO_FOREGROUND -> {
                        if (!openSince.containsKey(pkg)) {
                            openSince[pkg] = ts
                            val dayKey = Instant.ofEpochMilli(ts).atZone(zoneId).toLocalDate().format(DAY_FMT)
                            val acc = accum.getOrPut("$dayKey|$pkg") { DayAppAccum(dayKey, pkg) }
                            acc.launches += 1
                            acc.lastUsedMs = maxOf(acc.lastUsedMs, ts)
                        }
                    }
                    UsageEvents.Event.ACTIVITY_PAUSED, UsageEvents.Event.MOVE_TO_BACKGROUND -> {
                        val started = openSince.remove(pkg) ?: continue
                        if (ts > started) addDurationSplitByHour(accum, pkg, started, ts, zoneId)
                    }
                }
            }
            for ((pkg, started) in openSince) {
                if (endMs > started && endMs - started <= MAX_OPEN_SESSION_MS) {
                    addDurationSplitByHour(accum, pkg, started, endMs, zoneId)
                }
            }
        }

        if (accum.isEmpty()) {
            val stats = runCatching {
                usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, startMs, endMs)
            }.getOrNull().orEmpty()
            for (st in stats) {
                val pkg = st.packageName ?: continue
                val fgMs = st.totalTimeInForeground
                if (fgMs <= 0L) continue
                val last = st.lastTimeUsed.coerceIn(startMs, endMs)
                val dt = Instant.ofEpochMilli(last).atZone(zoneId)
                val dayKey = dt.toLocalDate().format(DAY_FMT)
                val acc = accum.getOrPut("$dayKey|$pkg") { DayAppAccum(dayKey, pkg) }
                acc.foregroundMs += fgMs
                acc.hourlyMs[dt.hour.coerceIn(0, 23)] += fgMs
                acc.lastUsedMs = maxOf(acc.lastUsedMs, last)
            }
        }

        return accum.values
            .filter { it.foregroundMs > 0L || it.launches > 0 }
            .map { acc ->
                val (label, isSys) = resolveApp(acc.packageName)
                WellbeingAppDailyEntry(
                    dayKey = acc.dayKey,
                    packageName = acc.packageName,
                    label = label,
                    category = AppCategory.classify(acc.packageName, isSys),
                    isSystemApp = isSys,
                    foregroundMs = acc.foregroundMs,
                    launches = acc.launches,
                    hourlyMs = acc.hourlyMs.toList(),
                    lastUsedMs = acc.lastUsedMs,
                )
            }
    }

    private fun addDurationSplitByHour(
        accum: HashMap<String, DayAppAccum>,
        pkg: String,
        startMs: Long,
        endMs: Long,
        zoneId: ZoneId,
    ) {
        var cur = startMs
        val capEnd = minOf(endMs, startMs + MAX_OPEN_SESSION_MS)
        while (cur < capEnd) {
            val zdt = Instant.ofEpochMilli(cur).atZone(zoneId)
            val nextHour = zdt.truncatedTo(java.time.temporal.ChronoUnit.HOURS).plusHours(1).toInstant().toEpochMilli()
            val sliceEnd = minOf(capEnd, nextHour)
            val delta = (sliceEnd - cur).coerceAtLeast(0L)
            val dayKey = zdt.toLocalDate().format(DAY_FMT)
            val acc = accum.getOrPut("$dayKey|$pkg") { DayAppAccum(dayKey, pkg) }
            acc.foregroundMs += delta
            acc.hourlyMs[zdt.hour.coerceIn(0, 23)] += delta
            acc.lastUsedMs = maxOf(acc.lastUsedMs, sliceEnd)
            cur = sliceEnd
        }
    }

    private class DayAppAccum(val dayKey: String, val packageName: String) {
        var foregroundMs: Long = 0L
        var launches: Int = 0
        var lastUsedMs: Long = 0L
        val hourlyMs = LongArray(24)
    }

    private const val MAX_OPEN_SESSION_MS = 4L * 60L * 60L * 1000L
}
