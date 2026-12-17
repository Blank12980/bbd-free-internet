package org.bootfi.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.nativebridge.NativeCallbacks
import org.bootfi.android.nativebridge.NativeEngine
import org.bootfi.android.service.AutoTuneContextFingerprint
import org.bootfi.android.service.AutoTuneProbe
import org.bootfi.android.service.AutoTuneScheduler
import org.bootfi.android.service.ProbeOutcome
import org.bootfi.android.service.SchedulerEffect
import org.bootfi.android.service.SchedulerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class AutoTuneNativeTest {
    @Test(timeout = 40_000)
    fun offlineVerificationThroughJniPreservesCacheAndSchedulesOneRetry() {
        val sockets = AtomicInteger()
        val callbacks = object : NativeCallbacks {
            override fun protectSocket(fd: Int): Boolean {
                sockets.incrementAndGet()
                return false // Stop at the socket boundary before any external connection.
            }

            override fun getConnectionOwnerUid(protocol: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int) = -1
            override fun getPackageForUid(uid: Int) = ""
            override fun onEngineEvent(eventJson: String) = Unit
        }
        val profile = BootfiDefaultPresets.defaultServicesProfile()
        val consents = PrivacyConsentState(allowExternalCfProxyRelay = false)
        val context = AutoTuneContextFingerprint(1, 2, profile.profileId, profile.revision, 0, consents.consentRevision)
        val launch = SchedulerEffect.LaunchProbe(1, context, isOneShotManual = false, requireFullSearch = false)
        val cached = LearnedNetworkStrategy(TcpDesyncMode.SPLIT, updatedAtMs = 10)
        val probe = AutoTuneProbe(profile, consents, cached, emptyMap(), launch, "wifi")
        val modes = mutableListOf<AvailabilityDiagMode>()
        val result = requireNotNull(probe.run({ true }) { request ->
            modes += request.mode
            val raw = NativeEngine.nativeRunDiagnosticsWithSecrets(
                BootfiJson.encodeToString(request), """{"secrets":{}}""", callbacks,
            )
            BootfiJson.decodeFromString<AvailabilityDiagReportDto>(raw)
        })
        assertTrue(sockets.get() > 0)
        assertEquals(listOf(AvailabilityDiagMode.VERIFY_ONLY), modes)
        assertEquals(ProbeOutcome.OFFLINE, result.outcome)
        assertNull(result.learn(profile, cached, 11))
        val state = SchedulerState(activeContext = context, activeOperationId = 1)
        val (_, effects) = AutoTuneScheduler.reduce(state, result.completion(launch), 1000)
        assertEquals(SchedulerEffect.ScheduleRetryTimer(89_000, 90_000), effects.single())
    }
}
