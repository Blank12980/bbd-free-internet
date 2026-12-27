package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.QualityHistoryEntry
import org.bootfi.android.model.QualityHistoryEnvelope
import java.util.concurrent.atomic.AtomicLong

/**
 * Bounded anonymized timeline store for `U11` / `B14` (`T14`).
 * Independent of `NetworkKnowledgeStore` and `ProfileRepository` (never stores domains, IPs, SSIDs, or package names).
 */
class QualityHistoryStore(
    private val storage: ProfileStorage,
) {
    private val seq = AtomicLong(1L)
    private val sessionList = mutableListOf<QualityHistoryEntry>()

    @Synchronized
    fun record(
        category: QualityEventCategory,
        outcome: String,
        reasonCode: String? = null,
        detailKey: String? = null,
        retention: HistoryRetentionPolicy,
        nowMs: Long,
    ): QualityHistoryEntry {
        val cutoffMs = nowMs - retentionDurationMs(retention)
        val existingPersisted = if (retention == HistoryRetentionPolicy.SESSION_ONLY) {
            emptyList()
        } else {
            loadPersistedLocked(cutoffMs, nowMs)
        }
        val maxPersistedId = existingPersisted.maxOfOrNull { it.id } ?: 0L
        val nextId = seq.updateAndGet { cur -> maxOf(cur, maxPersistedId + 1L) }
        seq.compareAndSet(nextId, nextId + 1L)
        val entry = QualityHistoryEntry(
            id = nextId,
            timestampMs = nowMs,
            category = category,
            outcome = sanitizeToken(outcome, 64),
            reasonCode = reasonCode?.let { sanitizeToken(it, 48) },
            detailKey = detailKey?.let { sanitizeToken(it, 64) },
        )
        if (retention == HistoryRetentionPolicy.SESSION_ONLY) {
            sessionList.add(0, entry)
            while (sessionList.size > MAX_ENTRIES) {
                sessionList.removeAt(sessionList.lastIndex)
            }
            storage.remove(KEY_QUALITY_HISTORY_V1)
            return entry
        }

        val combined = buildList {
            add(entry)
            addAll(existingPersisted)
        }.take(MAX_ENTRIES)
        if (savePersistedLocked(combined)) {
            sessionList.clear()
            sessionList.addAll(combined)
        }
        return entry
    }

    @Synchronized
    fun list(
        retention: HistoryRetentionPolicy,
        nowMs: Long,
    ): List<QualityHistoryEntry> {
        if (retention == HistoryRetentionPolicy.SESSION_ONLY) {
            return sessionList.toList()
        }
        val cutoffMs = nowMs - retentionDurationMs(retention)
        val persisted = loadPersistedLocked(cutoffMs, nowMs)
        sessionList.clear()
        sessionList.addAll(persisted)
        return persisted
    }

    /**
     * Immediately enforces shortened retention window or `SESSION_ONLY` purge on the persistent store.
     */
    @Synchronized
    fun applyRetentionPolicy(
        retention: HistoryRetentionPolicy,
        nowMs: Long,
    ) {
        if (retention == HistoryRetentionPolicy.SESSION_ONLY) {
            storage.remove(KEY_QUALITY_HISTORY_V1)
            return
        }
        val cutoffMs = nowMs - retentionDurationMs(retention)
        val pruned = loadPersistedLocked(cutoffMs, nowMs)
        if (savePersistedLocked(pruned)) {
            sessionList.clear()
            sessionList.addAll(pruned)
        }
    }

    @Synchronized
    fun clearAll() {
        sessionList.clear()
        storage.remove(KEY_QUALITY_HISTORY_V1)
    }

    private fun loadPersistedLocked(cutoffMs: Long, nowMs: Long): List<QualityHistoryEntry> {
        val raw = storage.getString(KEY_QUALITY_HISTORY_V1) ?: return emptyList()
        if (raw.toByteArray(Charsets.UTF_8).size > MAX_BYTES * 2) {
            storage.remove(KEY_QUALITY_HISTORY_V1)
            return emptyList()
        }
        val env = runCatching { BootfiJson.decodeFromString<QualityHistoryEnvelope>(raw) }.getOrNull()
            ?: return emptyList()
        return env.entries
            .filter { it.timestampMs in cutoffMs..(nowMs + 60_000L) }
            .take(MAX_ENTRIES)
    }

    private fun savePersistedLocked(entries: List<QualityHistoryEntry>): Boolean {
        val trimmed = entries.toMutableList()
        while (true) {
            val encoded = BootfiJson.encodeToString(QualityHistoryEnvelope(entries = trimmed))
            if (encoded.toByteArray(Charsets.UTF_8).size <= MAX_BYTES || trimmed.isEmpty()) {
                return runCatching {
                    storage.putString(KEY_QUALITY_HISTORY_V1, encoded)
                    true
                }.getOrDefault(false)
            }
            trimmed.removeAt(trimmed.lastIndex)
        }
    }

    private fun retentionDurationMs(policy: HistoryRetentionPolicy): Long = when (policy) {
        HistoryRetentionPolicy.SESSION_ONLY -> 0L
        HistoryRetentionPolicy.DAYS_7 -> 7L * 24L * 60L * 60L * 1000L
        HistoryRetentionPolicy.DAYS_30 -> 30L * 24L * 60L * 60L * 1000L
    }

    private fun sanitizeToken(raw: String, maxLen: Int): String =
        raw.replace(Regex("[\\r\\n\\t]+"), " ").trim().take(maxLen)

    companion object {
        const val KEY_QUALITY_HISTORY_V1 = "quality_history_v1"
        const val MAX_ENTRIES = 200
        const val MAX_BYTES = 64 * 1024
    }
}
