package org.bootfi.android.data

import android.content.Context

/**
 * Process-wide singleton provider so `MainViewModel` and `BootfiVpnService` share one
 * synchronized instance of `ProfileRepository`, `NetworkKnowledgeStore`, and `QualityHistoryStore`
 * instead of diverging via separate in-memory caches (`BUG-023`).
 */
object BootfiSharedStores {
    @Volatile
    private var repoInstance: ProfileRepository? = null

    @Volatile
    private var knowledgeInstance: NetworkKnowledgeStore? = null

    @Volatile
    private var historyInstance: QualityHistoryStore? = null

    fun profileRepository(context: Context): ProfileRepository =
        repoInstance ?: synchronized(this) {
            repoInstance ?: ProfileRepository(context.applicationContext).also {
                repoInstance = it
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
}
