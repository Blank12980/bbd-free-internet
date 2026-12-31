package org.bootfi.android.data

import android.content.Context
import org.bootfi.android.BuildConfig

/**
 * Process-wide singleton provider so `MainViewModel` and `BootfiVpnService` share one
 * synchronized instance of `ProfileRepository`, `NetworkKnowledgeStore`, `QualityHistoryStore`,
 * `TelemetryManifestResolver`, and `TelemetryCollector` instead of diverging via separate caches.
 */
object BootfiSharedStores {
    @Volatile
    private var repoInstance: ProfileRepository? = null

    @Volatile
    private var secretStoreInstance: SecretStore? = null

    @Volatile
    private var knowledgeInstance: NetworkKnowledgeStore? = null

    @Volatile
    private var historyInstance: QualityHistoryStore? = null

    @Volatile
    private var telemetryManifestInstance: TelemetryManifestResolver? = null

    @Volatile
    private var telemetryInstance: TelemetryCollector? = null

    @Volatile
    private var pluginRepoInstance: PluginRepository? = null

    @Volatile
    private var uiPrefsInstance: UiPreferencesStore? = null

    @Volatile
    private var wellbeingInstance: WellbeingStore? = null

    @Volatile
    private var personalWorkerInstance: PersonalWorkerStore? = null

    fun profileRepository(context: Context): ProfileRepository =
        repoInstance ?: synchronized(this) {
            repoInstance ?: ProfileRepository(context.applicationContext).also {
                repoInstance = it
            }
        }

    fun secretStore(context: Context): SecretStore =
        secretStoreInstance ?: synchronized(this) {
            secretStoreInstance ?: SecretStore(EncryptedSecretBackend(context.applicationContext)).also {
                secretStoreInstance = it
            }
        }

    fun knowledgeStore(context: Context): NetworkKnowledgeStore =
        knowledgeInstance ?: synchronized(this) {
            knowledgeInstance ?: NetworkKnowledgeStore(profileRepository(context).exposeStorage()).also {
                knowledgeInstance = it
            }
        }

    fun qualityHistoryStore(context: Context): QualityHistoryStore =
        historyInstance ?: synchronized(this) {
            historyInstance ?: QualityHistoryStore(profileRepository(context).exposeStorage()).also {
                historyInstance = it
            }
        }

    fun telemetryManifestResolver(context: Context): TelemetryManifestResolver =
        telemetryManifestInstance ?: synchronized(this) {
            telemetryManifestInstance ?: TelemetryManifestResolver(
                storage = profileRepository(context).exposeStorage(),
                defaultManifestUrl = BuildConfig.TELEMETRY_MANIFEST_URL,
                trustedPubkeysHex = BuildConfig.TELEMETRY_MANIFEST_PUBKEYS
                    .split(',', ';', ' ')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() },
            ).also {
                telemetryManifestInstance = it
            }
        }

    fun personalWorkerStore(context: Context): PersonalWorkerStore =
        personalWorkerInstance ?: synchronized(this) {
            personalWorkerInstance ?: PersonalWorkerStore(profileRepository(context).exposeStorage()).also {
                personalWorkerInstance = it
            }
        }

    fun telemetryCollector(context: Context): TelemetryCollector =
        telemetryInstance ?: synchronized(this) {
            val appCtx = context.applicationContext
            telemetryInstance ?: TelemetryCollector(
                storage = profileRepository(appCtx).exposeStorage(),
                appVersion = BuildConfig.VERSION_NAME,
                defaultEndpointUrl = BuildConfig.TELEMETRY_ENDPOINT,
                manifestResolver = telemetryManifestResolver(appCtx),
                buildChannel = BuildConfig.BUILD_CHANNEL,
                personalWorkerAuthProvider = {
                    val cfg = personalWorkerStore(appCtx).load()
                    if (!cfg.enabled || !cfg.roles.enableTelemetryAndPriors || !cfg.isConfigured()) {
                        null
                    } else {
                        val base = PersonalWorkerUrlValidator.normalizeBaseUrl(cfg.baseUrl)
                        val tok = secretStore(appCtx).getSecret(cfg.tokenSecretRef)?.trim().orEmpty()
                        if (base != null && tok.isNotEmpty()) {
                            "$base/v2/telemetry" to tok
                        } else {
                            null
                        }
                    }
                },
            ).also {
                telemetryInstance = it
            }
        }

    fun pluginRepository(context: Context): PluginRepository =
        pluginRepoInstance ?: synchronized(this) {
            pluginRepoInstance ?: PluginRepository(
                pluginsDir = java.io.File(context.applicationContext.filesDir, "bootfi_plugins"),
                storage = profileRepository(context).exposeStorage(),
            ).also {
                pluginRepoInstance = it
            }
        }

    fun uiPreferencesStore(context: Context): UiPreferencesStore =
        uiPrefsInstance ?: synchronized(this) {
            uiPrefsInstance ?: UiPreferencesStore(profileRepository(context).exposeStorage()).also {
                uiPrefsInstance = it
            }
        }

    fun wellbeingStore(context: Context): WellbeingStore =
        wellbeingInstance ?: synchronized(this) {
            wellbeingInstance ?: WellbeingStore(profileRepository(context).exposeStorage()).also {
                wellbeingInstance = it
            }
        }

    internal fun resetForTests() = synchronized(this) {
        repoInstance = null
        secretStoreInstance = null
        knowledgeInstance = null
        historyInstance = null
        telemetryManifestInstance = null
        telemetryInstance = null
        pluginRepoInstance = null
        uiPrefsInstance = null
        wellbeingInstance = null
        personalWorkerInstance = null
    }

    internal fun installTestSecretStore(store: SecretStore) = synchronized(this) {
        secretStoreInstance = store
    }
}
