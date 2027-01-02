package org.bootfi.android

import android.content.Intent
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiDefaultPresets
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
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.PrivateDnsDetector
import org.bootfi.android.service.QuickTilePolicy
import org.bootfi.android.ui.theme.BootfiContrastSolver
import org.bootfi.android.ui.theme.BootfiThemeMode
import org.bootfi.android.ui.theme.DEFAULT_ACCENT_HEX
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
        assertFalse(s5.allowInsecurePlaintextAuth)
        assertTrue(ConfigParsers.requiresPlaintextAuthConsent(parsedS5))
        assertEquals("s3cr3t", parsedS5.secrets[s5.passwordRef])

        val approvedS5 = ConfigParsers.withPlaintextAuthApproved(parsedS5).node.kind as NodeKind.Socks5
        assertTrue(approvedS5.allowInsecurePlaintextAuth)

        val explicitS5 = ConfigParsers.parseProxyUri("socks5h://alice:s3cr3t@proxy.test:1080?allow_plaintext=true").getOrThrow()
        assertTrue(ConfigParsers.requiresPlaintextAuthConsent(explicitS5))
        assertFalse((explicitS5.node.kind as NodeKind.Socks5).allowInsecurePlaintextAuth)

        val userOnlyS5 = ConfigParsers.parseProxyUri("socks5h://alice@proxy.test:1080").getOrThrow()
        assertTrue(ConfigParsers.requiresPlaintextAuthConsent(userOnlyS5))

        val httpsWithPrivateKeyFragment = ConfigParsers.parseImportText("https://edge.proxy:8443/#PrivateKey").getOrThrow()
        assertTrue(httpsWithPrivateKeyFragment.node.kind is NodeKind.HttpsProxy)

        val parsedHttps = ConfigParsers.parseProxyUri("https://edge.proxy:8443?sni=cdn.example").getOrThrow()
        val hsp = parsedHttps.node.kind as NodeKind.HttpsProxy
        assertEquals("edge.proxy", hsp.host)
        assertEquals(8443, hsp.port)
        assertEquals("cdn.example", hsp.sniOverride)
        assertFalse(hsp.connectUdp)
        assertFalse(BootfiJson.encodeToString(NodeKind.serializer(), hsp).contains("connect_udp"))
        val opted = ConfigParsers.parseProxyUri("https://edge.proxy:8443?connect_udp=true").getOrThrow().node
        assertTrue((opted.kind as NodeKind.HttpsProxy).connectUdp)
        val profile = ProfileConfig(nodes = listOf(opted))
        val wire = BootfiJson.encodeToString(ProfileConfig.serializer(), profile)
        assertEquals(profile, BootfiJson.decodeFromString(ProfileConfig.serializer(), wire))
        assertTrue(ConfigParsers.parseProxyUri("https://edge.proxy:8443?connect_udp=maybe").isFailure)
    }

    @Test
    fun contrastSolver_guaranteesWcagAAAndAAAAcrossAllFourThemesAndExtremeAccents() {
        assertEquals(BootfiThemeMode.DARK, BootfiThemeMode.SYSTEM.resolve(true))
        assertEquals(BootfiThemeMode.LIGHT, BootfiThemeMode.SYSTEM.resolve(false))
        assertEquals("#6366F1", DEFAULT_ACCENT_HEX)

        val sampleAccents = listOf(DEFAULT_ACCENT_HEX, "#2563EB", "#FACC15", "#10B981", "#71717A", "#EC4899")
        for (mode in BootfiThemeMode.entries) {
            val resolved = mode.resolve(systemIsDark = true)
            val minRequired = if (resolved.isHighContrast) 7.0 else 4.5
            val bg = BootfiContrastSolver.baseBgArgb(resolved)
            val surface = BootfiContrastSolver.baseSurfaceArgb(resolved)
            for (raw in sampleAccents) {
                val solved = BootfiContrastSolver.solveAccentTokens(resolved, raw)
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
        assertEquals("system", repo.getThemeMode())
        assertEquals("#6366F1", repo.getAccentHex())
        assertTrue(repo.isAutoCheckUpdatesEnabled())
        assertEquals(AppLanguage.SYSTEM, repo.getAppLanguage())
        assertFalse(repo.isDevModeEnabled(false))

        repo.setThemeMode("dark-hc")
        repo.setAccentHex("#10B981")
        repo.setAutoCheckUpdatesEnabled(false)
        repo.setAppLanguage(AppLanguage.EN)
        repo.setDevModeEnabled(true)

        assertEquals("dark-hc", repo.getThemeMode())
        assertEquals("#10B981", repo.getAccentHex())
        assertFalse(repo.isAutoCheckUpdatesEnabled())
        assertEquals(AppLanguage.EN, repo.getAppLanguage())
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

    @Test
    fun configParsers_parseAmneziaWgConfAndValidateConstraints() {
        val awgConf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.9.0.2/24
            MTU = 1340
            Jc = 5
            Jmin = 42
            Jmax = 96
            S1 = 30
            S2 = 60
            H1 = 100001
            H2 = 200002
            H3 = 300003
            H4 = 3141592653

            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = awg.example.net:51821
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()

        val parsed = ConfigParsers.parseImportText(awgConf).getOrThrow()
        assertTrue(parsed.node.name.startsWith("AWG "))
        val wg = parsed.node.kind as NodeKind.WireGuard
        val awg = wg.obfuscation!!
        assertEquals(5, awg.jc)
        assertEquals(42, awg.jmin)
        assertEquals(96, awg.jmax)
        assertEquals(30, awg.s1)
        assertEquals(60, awg.s2)
        assertEquals(100_001L, awg.h1)
        assertEquals(200_002L, awg.h2)
        assertEquals(300_003L, awg.h3)
        assertEquals(3_141_592_653L, awg.h4)
        assertNull(awg.validate())

        // JSON serialization roundtrip preserves unsigned 32-bit H4 & all fields.
        val jsonStr = BootfiJson.encodeToString(ProfileConfig.serializer(), ProfileConfig(nodes = listOf(parsed.node)))
        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), jsonStr)
        assertEquals(awg, (decoded.nodes.first().kind as NodeKind.WireGuard).obfuscation)

        // Legacy v0.1.0 / v0.2.0 WireGuard JSON without "obfuscation" field decodes cleanly.
        val legacyJson = """
            {
              "type": "wire_guard",
              "endpoint_host": "vpn.example.com",
              "endpoint_port": 51820,
              "peer_public_key_b64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
              "private_key_ref": "wg_priv"
            }
        """.trimIndent()
        val legacyWg = BootfiJson.decodeFromString(NodeKind.WireGuard.serializer(), legacyJson)
        assertNull(legacyWg.obfuscation)

        // Invalid AmneziaWG constraints must fail closed.
        val invalidConfs = listOf(
            // S1 + 56 == S2 collision
            awgConf.replace("S2 = 60", "S2 = 86"),
            // Duplicate magic header H1 == H2
            awgConf.replace("H2 = 200002", "H2 = 100001"),
            // Jmin > Jmax
            awgConf.replace("Jmin = 42", "Jmin = 120"),
            // Zero magic header H1 = 0
            awgConf.replace("H1 = 100001", "H1 = 0"),
            // Non-numeric H3
            awgConf.replace("H3 = 300003", "H3 = invalid"),
        )
        for (badConf in invalidConfs) {
            assertTrue("Expected failure for invalid AWG conf", ConfigParsers.parseImportText(badConf).isFailure)
        }

        // Randomizer always yields valid AWG 1.0 parameters.
        repeat(50) {
            assertNull(NodeKind.AmneziaWgConfig.generateRandom().validate())
        }
    }

    @Test
    fun defaultPresets_coverYoutubeTelegramDiscordWhatsappWithoutProxies() {
        val presets = BootfiDefaultPresets.allPresets()
        assertEquals(4, presets.size)
        assertTrue(presets.any { it.id == BootfiDefaultPresets.PRESET_ALLOWLIST_ID })

        for (spec in presets) {
            val nodes = spec.profile.nodes
            assertTrue("Preset ${spec.id} must have local nodes", nodes.isNotEmpty())
            assertTrue(
                "Preset ${spec.id} must NOT contain SOCKS5/HTTP/HTTPS/WireGuard proxies",
                nodes.all { it.kind is NodeKind.Direct || it.kind is NodeKind.LocalCompat },
            )
            assertTrue("Preset ${spec.id} must use DoH", spec.profile.dns is DnsConfig.DoH)
            val doh = spec.profile.dns as DnsConfig.DoH
            assertTrue(doh.bootstrapIps.isNotEmpty())
        }

        // Fresh install repository loads YouTube · Telegram · Discord · WhatsApp preset by default.
        val freshRepo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val freshProfile = freshRepo.loadActive()
        assertEquals(BootfiDefaultPresets.PRESET_SERVICES_ID, freshProfile.profileId)
        val doh = freshProfile.dns as DnsConfig.DoH
        assertTrue(doh.url.contains("dns.quad9.net"))
        val ytRule = freshProfile.appRules["com.google.android.youtube"]!!
        assertEquals(AppRuleKind.MANDATORY_NODE, ytRule.kind)
        assertFalse(ytRule.allowDirect)
        val tgNode = freshProfile.nodes.first { it.id == "compat_messengers" }.kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.AUTO, tgNode.desyncMode)
        assertTrue(tgNode.telegramWsBridge)
        assertEquals(6, tgNode.fakeTtl)

        // Verify per-service routing and clean Direct separation for banking/local apps.
        val ytVerdict = PolicyDryRunEvaluator.evaluate(
            profile = freshProfile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.google.android.youtube",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals("AllowedViaLocalCompat", ytVerdict.code)
        assertTrue(ytVerdict.title.contains("YouTube"))

        val discordVerdict = PolicyDryRunEvaluator.evaluate(
            profile = freshProfile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.discord",
            protocol = DryRunProtocol.UDP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals("AllowedViaLocalCompat", discordVerdict.code)
        assertTrue(discordVerdict.title.contains("Discord"))

        val tgVerdict = PolicyDryRunEvaluator.evaluate(
            profile = freshProfile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "org.telegram.messenger",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals("AllowedViaLocalCompat", tgVerdict.code)
        assertTrue(tgVerdict.title.contains("Telegram"))

        val waVerdict = PolicyDryRunEvaluator.evaluate(
            profile = freshProfile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.whatsapp",
            protocol = DryRunProtocol.UDP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals("AllowedViaLocalCompat", waVerdict.code)
        assertTrue(waVerdict.title.contains("WhatsApp"))

        val bankVerdict = PolicyDryRunEvaluator.evaluate(
            profile = freshProfile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "ru.sberbankmobile",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals("AppRuleDirectOnly", bankVerdict.code)

        // JSON serialization roundtrip preserves all LocalCompat fields including v2 desync settings.
        val encoded = BootfiJson.encodeToString(ProfileConfig.serializer(), freshProfile)
        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), encoded)
        val videoCompat = decoded.nodes.first { it.id == "compat_video" }.kind as NodeKind.LocalCompat
        assertEquals(2, videoCompat.splitDelayMs)
        assertTrue(videoCompat.blockQuic443)
        assertFalse(videoCompat.udpVoiceCompat)
        assertTrue(videoCompat.httpHostMix)
        assertEquals(TcpDesyncMode.AUTO, videoCompat.desyncMode)
        assertEquals(6, videoCompat.fakeTtl)
        assertFalse(videoCompat.telegramWsBridge)
    }

    @Test
    fun profileRepository_migratesLegacyV1PresetToV2OnceAndPreservesCustomWireGuard() {
        // 1. Legacy v1 built-in preset with user-customized rules & DNS -> D1 3-way migration preserves
        //    user rules, Kill Switch, LAN, and DNS without silent override, while updating untouched factory nodes.
        val legacyStorage = InMemoryProfileStorage()
        val legacyV1 = ProfileConfig(
            profileId = BootfiDefaultPresets.PRESET_SERVICES_ID,
            name = "YouTube · Telegram · Discord · WhatsApp",
            revision = 3L,
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            appRules = mapOf(
                "com.google.android.youtube" to AppRule(
                    kind = AppRuleKind.AUTO,
                    allowDirect = true,
                    allowedNodes = listOf("compat_video"),
                ),
            ),
            nodes = listOf(
                NodeConfig(
                    id = "compat_video",
                    name = "YouTube & Видео",
                    priority = 10,
                    kind = NodeKind.LocalCompat(),
                ),
                NodeConfig.directDefault(),
            ),
            dns = DnsConfig.DoH(url = "https://dns.google/dns-query", bootstrapIps = listOf("8.8.8.8")),
        )
        legacyStorage.putString("active_profile_v1", BootfiJson.encodeToString(ProfileConfig.serializer(), legacyV1))
        val repo = ProfileRepository(legacyStorage, "org.bootfi.android")
        val initRes = repo.initialize() as org.bootfi.android.model.ProfileLoadResult.Ready
        val migrated = initRes.activeProfile
        assertEquals(BootfiDefaultPresets.PRESET_SERVICES_ID, migrated.profileId)
        assertEquals(4L, migrated.revision)
        // User's AUTO rule and custom DNS must be preserved (never silently overwritten by preset upgrade).
        assertEquals(AppRuleKind.AUTO, migrated.appRules["com.google.android.youtube"]?.kind)
        assertTrue(migrated.appRules["com.google.android.youtube"]?.allowDirect ?: false)
        assertEquals("https://dns.google/dns-query", (migrated.dns as DnsConfig.DoH).url)
        // Untouched factory compat_video node updated to latest LocalCompat defaults.
        val updatedVideo = migrated.nodes.first { it.id == "compat_video" }.kind as NodeKind.LocalCompat
        assertTrue(updatedVideo.blockQuic443)
        assertTrue(updatedVideo.httpHostMix)
        assertNotNull(initRes.upgradeProposal)
        assertEquals("4", legacyStorage.getString("preset_migration_ver"))

        // Re-running initialize() is strictly idempotent (revision must not bump again).
        val secondRes = repo.initialize() as org.bootfi.android.model.ProfileLoadResult.Ready
        assertEquals(4L, secondRes.activeProfile.revision)

        // 2. Profile containing external WireGuard node MUST NEVER be overwritten even if sharing profileId.
        val customStorage = InMemoryProfileStorage()
        val customWg = ProfileConfig(
            profileId = BootfiDefaultPresets.PRESET_SERVICES_ID,
            name = "Custom WG",
            revision = 5L,
            nodes = listOf(
                NodeConfig(
                    id = "wg1",
                    name = "My WG",
                    kind = NodeKind.WireGuard(
                        endpointHost = "1.2.3.4",
                        endpointPort = 51820,
                        peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        privateKeyRef = "k1",
                    ),
                ),
                NodeConfig.directDefault(),
            ),
        )
        customStorage.putString("active_profile_v1", BootfiJson.encodeToString(ProfileConfig.serializer(), customWg))
        val customRepo = ProfileRepository(customStorage, "org.bootfi.android")
        val loadedCustom = customRepo.loadActive()
        assertEquals("Custom WG", loadedCustom.name)
        assertTrue(loadedCustom.nodes.any { it.kind is NodeKind.WireGuard })
    }

}
