package org.bootfi.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
enum class HistoryRetentionPolicy {
    @SerialName("session_only")
    SESSION_ONLY,

    @SerialName("days_7")
    DAYS_7,

    @SerialName("days_30")
    DAYS_30,
}

@Serializable
data class PrivacyConsentState(
    val autoCheckUpdates: Boolean = true,
    val backgroundAutoTuneProbes: Boolean = false,
    val allowExternalCfProxyRelay: Boolean = false,
    val allowSmartDnsRelay: Boolean = false,
    val allowSignedWasmTransports: Boolean = false,
    val allowRustPlugins: Boolean = false,
    val allowUnsignedLocalPlugins: Boolean = false,
    val allowExternalProxyScrapers: Boolean = false,
    val allowDnsTunneling: Boolean = false,
    val allowUnifiedPushBootstrap: Boolean = false,
    val allowExternalUrnetworkSdk: Boolean = false,
    val allowAnonymousTelemetry: Boolean = false,
    val allowDeviceActivityTracking: Boolean = false,
    val allowBrowserAccessibilityTracking: Boolean = false,
    val telemetryEndpointUrl: String = "",
    val telemetryManifestUrl: String = "",
    val rememberNetworkStrategies: Boolean = false,
    val historyRetention: HistoryRetentionPolicy = HistoryRetentionPolicy.SESSION_ONLY,
    val consentRevision: Long = 1L,
    val lastAutoUpdateCheckMs: Long? = null,
    val lastCfDirectoryFetchMs: Long? = null,
    val lastActiveProbeMs: Long? = null,
    val lastTelemetryUploadMs: Long? = null,
) {
    fun allowsAnyOptionalBackgroundTraffic(): Boolean =
        autoCheckUpdates ||
            backgroundAutoTuneProbes ||
            allowExternalCfProxyRelay ||
            allowSignedWasmTransports ||
            allowRustPlugins ||
            allowUnsignedLocalPlugins ||
            allowExternalProxyScrapers ||
            allowDnsTunneling ||
            allowUnifiedPushBootstrap ||
            allowExternalUrnetworkSdk ||
            allowAnonymousTelemetry
}
