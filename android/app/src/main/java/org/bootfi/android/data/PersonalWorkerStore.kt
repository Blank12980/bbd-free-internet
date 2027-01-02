package org.bootfi.android.data

import kotlinx.serialization.encodeToString
import org.bootfi.android.model.PersonalWorkerConfig

class PersonalWorkerStore(private val storage: ProfileStorage) {
    private val lock = Any()

    fun load(): PersonalWorkerConfig = synchronized(lock) {
        val raw = storage.getString(KEY_PERSONAL_WORKER_V1).orEmpty()
        if (raw.isBlank()) return PersonalWorkerConfig()
        runCatching { BootfiStrictJson.decodeFromString<PersonalWorkerConfig>(raw) }
            .getOrDefault(PersonalWorkerConfig())
    }

    fun save(config: PersonalWorkerConfig) = synchronized(lock) {
        storage.putString(KEY_PERSONAL_WORKER_V1, BootfiStrictJson.encodeToString(config))
    }

    fun clear() = synchronized(lock) {
        storage.putString(KEY_PERSONAL_WORKER_V1, "")
    }

    fun cachedProviderPriors(nowMs: Long = System.currentTimeMillis()): Map<String, List<Int>> = synchronized(lock) {
        val cfg = load()
        if (!cfg.enabled || !cfg.roles.enableTelemetryAndPriors || cfg.cachedProviderPriors.isEmpty()) {
            return emptyMap()
        }
        val ageMs = nowMs - cfg.cachedProviderPriorsAtMs
        if (cfg.cachedProviderPriorsAtMs <= 0L || ageMs !in 0L..PROVIDER_PRIORS_TTL_MS) {
            return emptyMap()
        }
        cfg.cachedProviderPriors
    }

    fun saveProviderPriors(priors: Map<String, List<Int>>, nowMs: Long = System.currentTimeMillis()) = synchronized(lock) {
        val cfg = load()
        if (!cfg.isConfigured()) return
        save(
            cfg.copy(
                cachedProviderPriors = priors,
                cachedProviderPriorsAtMs = nowMs,
            ),
        )
    }

    fun liveSecretRefs(): Set<String> = synchronized(lock) {
        val cfg = load()
        if (!cfg.isConfigured()) return emptySet()
        buildSet {
            if (cfg.tokenSecretRef.isNotBlank()) add(cfg.tokenSecretRef)
            add(PersonalWorkerConfig.VLESS_UUID_SECRET_REF)
            if (cfg.lastTurnUsername != null) add(PersonalWorkerConfig.TURN_PASSWORD_SECRET_REF)
        }
    }

    companion object {
        const val KEY_PERSONAL_WORKER_V1 = "personal_worker_v1"
        const val PROVIDER_PRIORS_TTL_MS = 7L * 24L * 60L * 60L * 1000L
    }
}
