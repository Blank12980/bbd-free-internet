package org.bootfi.android

import android.content.Intent
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DryRunDestination
import org.bootfi.android.data.DryRunProtocol
import org.bootfi.android.data.DryRunVerdictTone
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.PolicyDryRunEvaluator
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.SemVer
import org.bootfi.android.data.Sha256ChecksumsParser
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.PrivateDnsDetector
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootfiUnitTests {
    @Test
    fun secretStore_neverAppearsInExportedProfileJson() {
        val secrets = SecretStore(InMemorySecretBackend())
        secrets.saveSecret("wg_priv_1", "PRIVATE_KEY_TOP_SECRET")
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")

        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig.directDefault(),
                NodeConfig(
                    id = "wg1",
                    name = "WG",
                    kind = NodeKind.WireGuard(
                        endpointHost = "vpn.example.com",
                        endpointPort = 51820,
                        peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        privateKeyRef = "wg_priv_1",
                    ),
                ),
            ),
        )
        val exported = repo.exportProfileJson(profile)
        assertFalse(exported.contains("PRIVATE_KEY_TOP_SECRET"))
        assertTrue(exported.contains("wg_priv_1"))

        val bundle = secrets.exportForNative(ProfileSanitizer.collectSecretRefs(profile))
        assertEquals("PRIVATE_KEY_TOP_SECRET", bundle.secrets["wg_priv_1"])
    }

    @Test
    fun sanitizer_stripsOwnPackageFromImportedAllowList() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val malicious = ProfileConfig(
            scope = ScopeConfig.AllowList(setOf("org.bootfi.android", "com.example.browser")),
        )
        val json = BootfiJson.encodeToString(ProfileConfig.serializer(), malicious)
        val parsed = repo.parseImportedProfile(json).getOrThrow()
        val allow = parsed.scope as ScopeConfig.AllowList
        assertFalse("org.bootfi.android" in allow.packages)
        assertTrue("com.example.browser" in allow.packages)
    }

    @Test
    fun rollback_andNamedProfiles_workAsExpected() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val good = repo.saveActive(ProfileConfig(profileId = "work", name = "Working"), markLastKnownGood = true)
        repo.saveNamedProfile(good)
        val alt = ProfileConfig(profileId = "home", name = "Home")
        repo.saveNamedProfile(alt)

        repo.saveActive(ProfileConfig(profileId = "work", name = "Broken"), markLastKnownGood = false)
        assertEquals("Broken", repo.loadActive().name)

        val restored = repo.rollbackToLastKnownGood()
        assertNotNull(restored)
        assertEquals("Working", restored?.name)

        val switched = repo.switchToProfile("home")
        assertEquals("Home", switched?.name)
        assertEquals("Home", repo.loadActive().name)
    }

    @Test
    fun privateDnsDetector_andIdentityHashing_doNotExposeRawInputs() {
        assertEquals("off", PrivateDnsDetector.detectMode(false, "dns.google"))
        assertEquals("opportunistic", PrivateDnsDetector.detectMode(true, null))
        assertEquals("strict", PrivateDnsDetector.detectMode(true, "dns.google"))

        val id = PrivateDnsDetector.hashIdentity("wifi", 42L, "SecretSsidHint")
        assertEquals(16, id.length)
        assertFalse(id.contains("SecretSsidHint"))
    }

    @Test
    fun quickTilePolicy_blocksSilentStopUnderLockdown() {
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_LOCKDOWN_WARNING,
            QuickTilePolicy.decide(isRunning = true, hasVpnConsent = true, isLockdownEnabled = true),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.OPEN_APP_FOR_CONSENT,
            QuickTilePolicy.decide(isRunning = false, hasVpnConsent = false, isLockdownEnabled = false),
        )
        assertEquals(
            QuickTilePolicy.TileDecision.START_VPN,
            QuickTilePolicy.decide(isRunning = false, hasVpnConsent = true, isLockdownEnabled = false),
        )
    }

    @Test
    fun bootAutostartPolicy_enforcesFiveMinuteWindowAndConsent() {
        assertTrue(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_BOOT_COMPLETED,
                optInEnabled = true,
                hasVpnConsent = true,
                elapsedRealtimeMs = 60_000L,
            ),
        )
        assertFalse(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_BOOT_COMPLETED,
                optInEnabled = true,
                hasVpnConsent = true,
                elapsedRealtimeMs = 600_000L,
            ),
        )
        assertFalse(
            BootAutostartPolicy.shouldAutoStart(
                action = Intent.ACTION_BOOT_COMPLETED,
                optInEnabled = true,
                hasVpnConsent = false,
                elapsedRealtimeMs = 30_000L,
            ),
        )
    }

    @Test
    fun polymorphicModels_encodeExactModeDiscriminatorsForRust() {
        val prof = ProfileConfig(
            dns = DnsConfig.DoH(url = "https://dns.google/dns-query"),
            captivePortalPolicy = CaptivePortalPolicy.TemporaryBypass(123456L),
        )
        val raw = BootfiJson.encodeToString(ProfileConfig.serializer(), prof)
        assertTrue(raw.contains(""""mode":"doh""""))
        assertTrue(raw.contains(""""mode":"temporary_bypass""""))
        assertTrue(raw.contains(""""mode":"all_apps""""))
        assertNull(ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android").loadLastKnownGood())
    }

    @Test
    fun semVer_andSha256SumsParser_validateReleaseMetadata() {
        val v010 = SemVer.parse("v0.1.0")!!
        val v011 = SemVer.parse("0.1.1")!!
        val v020rc = SemVer.parse("v0.2.0-rc1")!!
        val v020 = SemVer.parse("v0.2.0")!!
        assertTrue(v011 > v010)
        assertTrue(v020 > v020rc)
        assertTrue(v020 > v011)

        val sums = Sha256ChecksumsParser.parse(
            """
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  bootfi-v0.2.0-universal-release.apk
            fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *dist/other.bin
            """.trimIndent(),
        )
        assertEquals(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            sums["bootfi-v0.2.0-universal-release.apk"],
        )
        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            sums["other.bin"],
        )
    }

    @Test
    fun configParsers_parseWireGuardConfAndProxyUris() {
        val wgConf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.7.0.2/24, fd00::2/64
            MTU = 1360

            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
            Endpoint = vpn.example.net:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 20
        """.trimIndent()

        val parsedWg = ConfigParsers.parseImportText(wgConf).getOrThrow()
        val wg = parsedWg.node.kind as NodeKind.WireGuard
        assertEquals("vpn.example.net", wg.endpointHost)
        assertEquals(51820, wg.endpointPort)
        assertEquals("10.7.0.2/24", wg.localIpv4)
        assertEquals("fd00::2/64", wg.localIpv6)
        assertEquals(1360, wg.mtu)
        assertEquals(20, wg.keepaliveSecs)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", parsedWg.secrets[wg.privateKeyRef])
        assertEquals("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", parsedWg.secrets[wg.presharedKeyRef])

        val parsedS5 = ConfigParsers.parseProxyUri("socks5h://alice:s3cr3t@proxy.test:1080#MyNode").getOrThrow()
        val s5 = parsedS5.node.kind as NodeKind.Socks5
        assertEquals("MyNode", parsedS5.node.name)
        assertEquals("proxy.test", s5.host)
        assertEquals(1080, s5.port)
        assertEquals("alice", s5.username)
        assertTrue(s5.remoteDns)
        assertTrue(s5.allowInsecurePlaintextAuth)
        assertEquals("s3cr3t", parsedS5.secrets[s5.passwordRef])

        val parsedHttps = ConfigParsers.parseProxyUri("https://edge.proxy:8443?sni=cdn.example").getOrThrow()
        val hsp = parsedHttps.node.kind as NodeKind.HttpsProxy
        assertEquals("edge.proxy", hsp.host)
        assertEquals(8443, hsp.port)
        assertEquals("cdn.example", hsp.sniOverride)
    }

    @Test
    fun contrastSolver_guaranteesWcagAAAndAAAAcrossAllFourThemesAndExtremeAccents() {
        val sampleAccents = listOf("#2563EB", "#FACC15", "#10B981", "#71717A", "#EC4899")
        for (mode in BootfiThemeMode.entries) {
            val minRequired = if (mode.isHighContrast) 7.0 else 4.5
            val bg = BootfiContrastSolver.baseBgArgb(mode)
            val surface = BootfiContrastSolver.baseSurfaceArgb(mode)
            for (raw in sampleAccents) {
                val solved = BootfiContrastSolver.solveAccentTokens(mode, raw)
                val fgBgRatio = BootfiContrastSolver.contrastRatio(solved.accentFgArgb, bg)
                val fgSurfaceRatio = BootfiContrastSolver.contrastRatio(solved.accentFgArgb, surface)
                val buttonRatio = BootfiContrastSolver.contrastRatio(solved.onAccentArgb, solved.accentArgb)
                assertTrue("accentFg vs bg failed for $mode / $raw: $fgBgRatio", fgBgRatio >= minRequired)
                assertTrue("accentFg vs surface failed for $mode / $raw: $fgSurfaceRatio", fgSurfaceRatio >= minRequired)
                assertTrue("onAccent vs accent failed for $mode / $raw: $buttonRatio", buttonRatio >= minRequired)
            }
        }
    }

    @Test
    fun profileRepository_persistsThemeAccentAndDevMode() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        assertEquals("dark", repo.getThemeMode())
        assertEquals("#2563EB", repo.getAccentHex())
        assertFalse(repo.isDevModeEnabled(false))

        repo.setThemeMode("dark-hc")
        repo.setAccentHex("#10B981")
        repo.setDevModeEnabled(true)

        assertEquals("dark-hc", repo.getThemeMode())
        assertEquals("#10B981", repo.getAccentHex())
        assertTrue(repo.isDevModeEnabled(false))
    }

    @Test
    fun policyDryRunEvaluator_enforcesFailClosedAndRoutingInvariants() {
        val wgNode = NodeConfig(
            id = "wg1",
            name = "WG Fra",
            enabled = true,
            priority = 10,
            kind = NodeKind.WireGuard(
                endpointHost = "185.199.108.42",
                endpointPort = 51820,
                peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                privateKeyRef = "wg_priv",
            ),
        )
        val profile = ProfileConfig(
            killSwitch = KillSwitchMode.STRICT,
            nodes = listOf(wgNode, NodeConfig.directDefault()),
            allowIpv6 = false,
            appRules = mapOf(
                "com.discord" to AppRule(
                    kind = AppRuleKind.MANDATORY_NODE,
                    allowedNodes = listOf("wg1"),
                ),
            ),
        )

        val unknownRes = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = null,
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals(DryRunVerdictTone.BLOCKED, unknownRes.tone)
        assertEquals("UnknownOwnerFailClosed", unknownRes.code)

        val discordRes = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.discord",
            protocol = DryRunProtocol.UDP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals(DryRunVerdictTone.PROTECTED, discordRes.tone)
        assertEquals("AllowedViaPinnedNode", discordRes.code)
        assertTrue(discordRes.title.contains("WG Fra"))

        val lanRes = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.discord",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.LAN,
        )
        assertEquals(DryRunVerdictTone.BLOCKED, lanRes.tone)
        assertEquals("LanBlockedByStrict", lanRes.code)
    }

    @Test
    fun tunSignatureHash_changesWhenTunParametersChange() {
        val base = ProfileConfig(mtu = MtuConfig(tunMtu = 1420, wireguardMtu = 1280))
        val changedMtu = base.copy(mtu = MtuConfig(tunMtu = 1380, wireguardMtu = 1280))
        val changedScope = base.copy(scope = ScopeConfig.DenyList(setOf("com.example")))
        val sigBase = TunSignatureHash.compute(base)
        assertTrue(sigBase.startsWith("sig-"))
        assertFalse(sigBase == TunSignatureHash.compute(changedMtu))
        assertFalse(sigBase == TunSignatureHash.compute(changedScope))
    }
}
