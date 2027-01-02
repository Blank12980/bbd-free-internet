package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NetworkKnowledgeEnvelopeV2

/**
 * Stores learned per-network DPI strategies separately from `UserProfile` (`B10`, `T10`).
 * Enforces entry count (`<= 16`), serialized size (`<= 64 KiB`), TTL, clock-jump downgrades,
 * LRU eviction without extending TTL on reads, and immediate purge when persistence is disabled.
 */
class NetworkKnowledgeStore(
    private val storage: ProfileStorage,
) {
    private val sessionEntries = linkedMapOf<String, NetworkKnowledgeEntryV2>()

    @Synchronized
    fun put(
        entry: NetworkKnowledgeEntryV2,
        rememberPersistent: Boolean,
        nowMs: Long,
    ) {
        val sanitized = if (entry.updatedAtMs > nowMs + MAX_FUTURE_CLOCK_SKEW_MS) {
            entry.copy(updatedAtMs = nowMs, confidence = NetworkConfidence.UNVERIFIED)
        } else {
            entry
        }

        val trimmedStats = if (sanitized.strategyStats.size > MAX_STRATEGY_STATS_PER_NETWORK) {
            sanitized.strategyStats.entries
                .sortedByDescending { it.value.getOrNull(1) ?: 0 }
                .take(MAX_STRATEGY_STATS_PER_NETWORK)
                .associate { it.key to it.value }
        } else {
            sanitized.strategyStats
        }
        val normalized = if (trimmedStats !== sanitized.strategyStats) {
            sanitized.copy(strategyStats = trimmedStats)
        } else {
            sanitized
        }

        if (!rememberPersistent) {
            sessionEntries.remove(normalized.networkKey)
            sessionEntries[normalized.networkKey] = normalized
            pruneMap(sessionEntries, nowMs)
            storage.remove(KEY_NETWORK_KNOWLEDGE_V2)
            return
        }

        val persisted = loadPersistedMap(nowMs).toMutableMap()
        persisted.remove(normalized.networkKey)
        persisted[normalized.networkKey] = normalized
        val pruned = linkedMapOf<String, NetworkKnowledgeEntryV2>()
        persisted.forEach { (k, v) -> pruned[k] = v }
        pruneMap(pruned, nowMs)

        var encoded = BootfiJson.encodeToString(NetworkKnowledgeEnvelopeV2(entries = pruned))
        if (encoded.toByteArray(Charsets.UTF_8).size > MAX_BYTES) {
            // Compact strategyStats across entries first so all 16 networks stay comfortably inside 64 KiB.
            for ((k, v) in pruned.toList()) {
                if (v.strategyStats.size > COMPACT_STRATEGY_STATS_PER_NETWORK) {
                    pruned[k] = v.copy(
                        strategyStats = v.strategyStats.entries
                            .sortedByDescending { it.value.getOrNull(1) ?: 0 }
                            .take(COMPACT_STRATEGY_STATS_PER_NETWORK)
                            .associate { it.key to it.value },
                    )
                }
            }
            encoded = BootfiJson.encodeToString(NetworkKnowledgeEnvelopeV2(entries = pruned))
        }
        while (encoded.toByteArray(Charsets.UTF_8).size > MAX_BYTES && pruned.size > 1) {
            val oldestKey = pruned.keys.firstOrNull() ?: break
            pruned.remove(oldestKey)
            encoded = BootfiJson.encodeToString(NetworkKnowledgeEnvelopeV2(entries = pruned))
        }
        if (encoded.toByteArray(Charsets.UTF_8).size > MAX_BYTES && normalized.networkKey in pruned) {
            val current = pruned.getValue(normalized.networkKey)
            val compacted = current.copy(
                resolvedServiceStrategies = current.resolvedServiceStrategies.mapValues { (_, v) ->
                    v.copy(detail = null)
                },
                strategyStats = current.strategyStats.entries
                    .sortedByDescending { it.value.getOrNull(1) ?: 0 }
                    .take(12)
                    .associate { it.key to it.value },
            )
            pruned[normalized.networkKey] = compacted
            encoded = BootfiJson.encodeToString(NetworkKnowledgeEnvelopeV2(entries = pruned))
        }
        if (encoded.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) {
            sessionEntries.clear()
            sessionEntries.putAll(pruned)
            storage.putString(KEY_NETWORK_KNOWLEDGE_V2, encoded)
        } else {
            // Keep existing persisted state untouched if the compacted single entry still overflows.
            // Update only in-memory cache for the active session without clobbering disk.
            sessionEntries.remove(normalized.networkKey)
            sessionEntries[normalized.networkKey] = normalized
            pruneMap(sessionEntries, nowMs)
        }
    }

    /**
     * Reads without extending TTL (`updatedAtMs`). Downgrades future timestamps or expired records.
     */
    @Synchronized
    fun get(
        networkKey: String,
        rememberPersistent: Boolean,
        nowMs: Long,
    ): NetworkKnowledgeEntryV2? {
        val rawEntry = if (rememberPersistent) {
            loadPersistedMap(nowMs)[networkKey]
        } else {
            sessionEntries[networkKey]
        } ?: return null

        if (rawEntry.updatedAtMs > nowMs + MAX_FUTURE_CLOCK_SKEW_MS) {
            return rawEntry.copy(confidence = NetworkConfidence.UNVERIFIED)
        }
        if (rawEntry.updatedAtMs <= 0L) {
            return null
        }
        val ageMs = (nowMs - rawEntry.updatedAtMs).coerceAtLeast(0L)
        if (ageMs >= PERSISTENT_MAX_AGE_MS) {
            return null
        }
        return rawEntry
    }

    @Synchronized
    fun listAll(
        rememberPersistent: Boolean,
        nowMs: Long,
    ): Map<String, NetworkKnowledgeEntryV2> =
        if (rememberPersistent) {
            loadPersistedMap(nowMs)
        } else {
            val copy = linkedMapOf<String, NetworkKnowledgeEntryV2>()
            sessionEntries.forEach { (k, v) -> copy[k] = v }
            pruneMap(copy, nowMs)
            copy
        }

    @Synchronized
    fun count(rememberPersistent: Boolean, nowMs: Long): Int =
        listAll(rememberPersistent, nowMs).size

    @Synchronized
    fun setPersistenceEnabled(enabled: Boolean) {
        if (!enabled) {
            storage.remove(KEY_NETWORK_KNOWLEDGE_V2)
        }
    }

    @Synchronized
    fun forgetNetwork(networkKey: String, rememberPersistent: Boolean, nowMs: Long) {
        sessionEntries.remove(networkKey)
        if (rememberPersistent) {
            val cur = linkedMapOf<String, NetworkKnowledgeEntryV2>()
            cur.putAll(loadPersistedMap(nowMs))
            cur.remove(networkKey)
            storage.putString(KEY_NETWORK_KNOWLEDGE_V2, BootfiJson.encodeToString(NetworkKnowledgeEnvelopeV2(entries = cur)))
        } else {
            storage.remove(KEY_NETWORK_KNOWLEDGE_V2)
        }
    }

    @Synchronized
    fun clearAll() {
        sessionEntries.clear()
        storage.remove(KEY_NETWORK_KNOWLEDGE_V2)
    }

    private fun loadPersistedMap(nowMs: Long): Map<String, NetworkKnowledgeEntryV2> {
        val raw = storage.getString(KEY_NETWORK_KNOWLEDGE_V2) ?: return emptyMap()
        if (raw.toByteArray(Charsets.UTF_8).size > MAX_BYTES * 2) {
            storage.remove(KEY_NETWORK_KNOWLEDGE_V2)
            return emptyMap()
        }
        val decoded = runCatching {
            BootfiJson.decodeFromString<NetworkKnowledgeEnvelopeV2>(raw)
        }.getOrNull() ?: return emptyMap()
        val out = linkedMapOf<String, NetworkKnowledgeEntryV2>()
        decoded.entries.forEach { (k, v) -> out[k] = v }
        pruneMap(out, nowMs)
        return out
    }

    private fun pruneMap(
        map: LinkedHashMap<String, NetworkKnowledgeEntryV2>,
        nowMs: Long,
    ) {
        val iter = map.entries.iterator()
        while (iter.hasNext()) {
            val e = iter.next().value
            if (e.updatedAtMs <= 0L || (nowMs > e.updatedAtMs && (nowMs - e.updatedAtMs) >= PERSISTENT_MAX_AGE_MS)) {
                iter.remove()
            }
        }
        while (map.size > MAX_ENTRIES) {
            // Evict oldest written entry by LinkedHashMap insertion/update order (reads never renew order).
            val oldestKey = map.keys.firstOrNull() ?: break
            map.remove(oldestKey)
        }
    }

    companion object {
        const val KEY_NETWORK_KNOWLEDGE_V2 = "network_knowledge_v2"
        const val MAX_ENTRIES = 16
        const val MAX_BYTES = 64 * 1024
        const val MAX_STRATEGY_STATS_PER_NETWORK = 48
        const val COMPACT_STRATEGY_STATS_PER_NETWORK = 24
        const val PERSISTENT_MAX_AGE_MS = 7L * 24L * 60L * 60L * 1000L
        const val MAX_FUTURE_CLOCK_SKEW_MS = 60_000L
    }
}
