package org.bootfi.android.data

/**
 * Optional drop-in hook for a user-supplied `URnetworkSdk.aar` placed in `android/app/libs/`.
 *
 * Architectural invariant:
 * - Zero Go/MPL binaries are bundled in BootFI's repo or CI builds.
 * - Uses safe reflection against `com.bringyour.sdk.Sdk` when present and opted-in via
 *   `allowExternalUrnetworkSdk`; otherwise cleanly reports [Availability.NotBundled].
 */
object UrNetworkBridge {
    private const val SDK_CLASS = "com.bringyour.sdk.Sdk"

    sealed interface Availability {
        data object NotBundled : Availability
        data object DisabledByConsent : Availability
        data class Ready(val className: String) : Availability
    }

    fun probeAvailability(consentEnabled: Boolean): Availability {
        if (!consentEnabled) return Availability.DisabledByConsent
        val found = runCatching {
            Class.forName(SDK_CLASS, false, UrNetworkBridge::class.java.classLoader)
        }.isSuccess
        return if (found) Availability.Ready(SDK_CLASS) else Availability.NotBundled
    }
}
