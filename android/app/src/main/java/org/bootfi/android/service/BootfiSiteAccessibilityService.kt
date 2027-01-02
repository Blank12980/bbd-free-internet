package org.bootfi.android.service

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.bootfi.android.data.BootfiSharedStores

/**
 * Strictly opt-in AccessibilityService that reads only known browser address-bar view IDs
 * from an explicit browser allowlist when BOTH `allowDeviceActivityTracking` AND
 * `allowBrowserAccessibilityTracking` are enabled by the user.
 */
class BootfiSiteAccessibilityService : AccessibilityService() {
    @Volatile
    private var lastConsentSyncMs: Long = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        serviceConnected = true
        syncConsentFromPrefs()
    }

    override fun onDestroy() {
        serviceConnected = false
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val now = System.currentTimeMillis()
        if (now - lastConsentSyncMs > CONSENT_SYNC_INTERVAL_MS) {
            syncConsentFromPrefs()
            lastConsentSyncMs = now
        }
        val pkg = event.packageName?.toString() ?: return
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED && pkg.isNotBlank()) {
            _foregroundPackageFlow.value = pkg
        }
        if (!trackingEnabled) return
        val urlBarIds = BROWSER_URL_BAR_IDS[pkg] ?: return
        val root = rootInActiveWindow ?: return
        try {
            for (viewId in urlBarIds) {
                val nodes = root.findAccessibilityNodeInfosByViewId(viewId)
                if (nodes.isNullOrEmpty()) continue
                for (node in nodes) {
                    if (node.isPassword) continue
                    val raw = node.text?.toString()?.takeIf { it.isNotBlank() } ?: continue
                    val accepted = BootfiSharedStores.wellbeingStore(applicationContext)
                        .ingestBrowserVisit(raw, pkg, now)
                    if (accepted) return
                }
            }
        } finally {
            @Suppress("DEPRECATION")
            root.recycleIfNeeded()
        }
    }

    override fun onInterrupt() = Unit

    private fun syncConsentFromPrefs() {
        val consents = runCatching {
            BootfiSharedStores.profileRepository(applicationContext).getPrivacyConsents()
        }.getOrNull()
        trackingEnabled = consents != null &&
            consents.allowDeviceActivityTracking &&
            consents.allowBrowserAccessibilityTracking
    }

    @Suppress("DEPRECATION")
    private fun AccessibilityNodeInfo.recycleIfNeeded() {
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching { recycle() }
        }
    }

    companion object {
        @Volatile
        var trackingEnabled: Boolean = false

        @Volatile
        var serviceConnected: Boolean = false

        private val _foregroundPackageFlow = MutableStateFlow<String?>(null)
        val foregroundPackageFlow: StateFlow<String?> = _foregroundPackageFlow.asStateFlow()

        private const val CONSENT_SYNC_INTERVAL_MS = 10_000L

        internal val BROWSER_URL_BAR_IDS: Map<String, List<String>> = mapOf(
            "com.android.chrome" to listOf("com.android.chrome:id/url_bar"),
            "com.chrome.beta" to listOf("com.chrome.beta:id/url_bar"),
            "com.chrome.dev" to listOf("com.chrome.dev:id/url_bar"),
            "com.chrome.canary" to listOf("com.chrome.canary:id/url_bar"),
            "com.brave.browser" to listOf("com.brave.browser:id/url_bar"),
            "com.microsoft.emmx" to listOf("com.microsoft.emmx:id/url_bar"),
            "com.vivaldi.browser" to listOf("com.vivaldi.browser:id/url_bar"),
            "com.kiwibrowser.browser" to listOf("com.kiwibrowser.browser:id/url_bar"),
            "org.bromite.bromite" to listOf("org.bromite.bromite:id/url_bar"),
            "org.cromite.cromite" to listOf("org.cromite.cromite:id/url_bar"),
            "app.vanadium.browser" to listOf("app.vanadium.browser:id/url_bar"),
            "com.yandex.browser" to listOf(
                "com.yandex.browser:id/bro_omnibar_address_title_text",
                "com.yandex.browser:id/bro_omnibar_collapsed_title",
            ),
            "com.opera.browser" to listOf("com.opera.browser:id/url_field"),
            "com.opera.mini.native" to listOf("com.opera.mini.native:id/url_field"),
            "com.sec.android.app.sbrowser" to listOf("com.sec.android.app.sbrowser:id/location_bar_edit_text"),
            "com.duckduckgo.mobile.android" to listOf("com.duckduckgo.mobile.android:id/omnibarTextInput"),
            "org.mozilla.firefox" to listOf(
                "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
                "org.mozilla.firefox:id/url_bar_title",
            ),
            "org.mozilla.firefox_beta" to listOf("org.mozilla.firefox_beta:id/mozac_browser_toolbar_url_view"),
            "org.mozilla.fenix" to listOf("org.mozilla.fenix:id/mozac_browser_toolbar_url_view"),
            "org.mozilla.focus" to listOf("org.mozilla.focus:id/display_url"),
        )
    }
}
