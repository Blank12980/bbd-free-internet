package org.bootfi.android

import org.bootfi.android.data.BankingAppsCatalog
import org.bootfi.android.data.TunRebuildClassifier
import org.bootfi.android.data.TunReconfigAction
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.PowerSettings
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.BankingAutoPauseStateMachine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BankingAppsAndPauseTest {
    @Test
    fun catalogMatchesKnownPrefixesAndCustomPackages() {
        assertTrue(BankingAppsCatalog.isBankingPackage("ru.sberbankmobile"))
        assertTrue(BankingAppsCatalog.isBankingPackage("com.idamob.tinkoff.android"))
        assertTrue(BankingAppsCatalog.isBankingPackage("ru.tbank.someclone"))
        assertTrue(BankingAppsCatalog.isBankingPackage("ru.rostel"))
        assertFalse(BankingAppsCatalog.isBankingPackage("com.google.android.youtube"))
        assertTrue(BankingAppsCatalog.isBankingPackage("com.custom.sbol", setOf("com.custom.sbol")))
        assertEquals("com.custom.sbol", BankingAppsCatalog.normalizePackage("  com.custom.sbol  "))
        assertEquals(null, BankingAppsCatalog.normalizePackage("invalid pkg!"))
    }

    @Test
    fun autoPauseStateMachinePausesImmediatelyAndDebouncesExitForOtp() {
        val fsm = BankingAutoPauseStateMachine(exitDebounceMs = 4_000L)
        val act1 = fsm.onForegroundPackage("ru.sberbankmobile", emptySet(), "org.bootfi.android", 1_000L)
        assertEquals(BankingAutoPauseStateMachine.Action.Pause("ru.sberbankmobile"), act1)

        // Switching to SMS app for 2s must NOT flap VPN back on.
        assertEquals(
            BankingAutoPauseStateMachine.Action.None,
            fsm.onForegroundPackage("com.google.android.apps.messaging", emptySet(), "org.bootfi.android", 3_000L),
        )
        // After 4s elapsed outside bank app, VPN resumes cleanly.
        assertEquals(
            BankingAutoPauseStateMachine.Action.Resume,
            fsm.onForegroundPackage("com.google.android.youtube", emptySet(), "org.bootfi.android", 5_100L),
        )
    }

    @Test
    fun tunSignatureRebuildsWhenBankingExclusionOrCustomPackagesChange() {
        val base = ProfileConfig(
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            scope = ScopeConfig.AllApps,
            powerSettings = PowerSettings(excludeBankingApps = true),
        )
        val sigBase = TunSignatureHash.buildCanonicalSignature(base)
        val toggledOff = base.copy(powerSettings = PowerSettings(excludeBankingApps = false))
        assertEquals(
            TunReconfigAction.REBUILD_TUN,
            TunRebuildClassifier.classify(sigBase, base, toggledOff, base.mtu.tunMtu, base.allowIpv6),
        )

        val addedClone = base.copy(
            powerSettings = PowerSettings(
                excludeBankingApps = true,
                customBankPackages = setOf("com.example.sbol"),
            ),
        )
        assertEquals(
            TunReconfigAction.REBUILD_TUN,
            TunRebuildClassifier.classify(sigBase, base, addedClone, base.mtu.tunMtu, base.allowIpv6),
        )
    }
}
