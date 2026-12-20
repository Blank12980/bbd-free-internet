package org.bootfi.android

import android.content.Intent
import org.bootfi.android.data.AppLanguage
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiErrorTranslator
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.CfProxyDomainUpdater
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.DryRunDestination
import org.bootfi.android.data.DryRunProtocol
import org.bootfi.android.data.DryRunVerdictTone
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.NetworkStrategyKey
import org.bootfi.android.data.PolicyDryRunEvaluator
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.SemVer
import org.bootfi.android.data.Sha256ChecksumsParser
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneSnapshot
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.AvailabilityDiagReportDto
import org.bootfi.android.model.AvailabilityDiagRequestDto
import org.bootfi.android.model.AvailabilityDiagSummaryDto
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.CaptivePortalPolicy
import org.bootfi.android.model.DiagProgressEventDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DomainStrategyMethod
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LocalCompatFormatters
import org.bootfi.android.model.LockLayer
import org.bootfi.android.model.LockLayerStateDto
import org.bootfi.android.model.MtuConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.NodeServiceCheckDto
import org.bootfi.android.model.ProbeNodeResponseDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ResolvedDomainStrategy
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.ServiceCheckStatus
import org.bootfi.android.model.ServiceTargetReportDto
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.service.AdaptiveMtuPolicy
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.service.BootAutostartPolicy
import org.bootfi.android.service.Ipv6LinkDetector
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
import java.net.InetAddress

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
        assertFalse(ConfigParsers.requiresPlaintextAuthConsent(explicitS5))
        assertTrue((explicitS5.node.kind as NodeKind.Socks5).allowInsecurePlaintextAuth)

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
        assertEquals(3, presets.size)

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

    @Test
    fun availabilityDiagnosticsDtos_roundtripRustWireFormat() {
        val req = AvailabilityDiagRequestDto(
            mode = AvailabilityDiagMode.FULL,
            compatProfile = NodeKind.LocalCompat(desyncMode = TcpDesyncMode.SPLIT),
        )
        val reqJson = BootfiJson.encodeToString(AvailabilityDiagRequestDto.serializer(), req)
        assertTrue(reqJson.contains("\"mode\":\"full\""))
        assertTrue(reqJson.contains("\"desync_mode\":\"split\""))

        val rustReportJson = """
            {
              "ok": true,
              "mode": "full",
              "elapsed_ms": 3180,
              "summary": {
                "base_internet_ok": true,
                "working_doh_servers": ["9.9.9.9 (42 ms)"],
                "quic_blocked": true,
                "telegram_ip_blocked": true,
                "recommended_desync_mode": "split",
                "recommended_strategy_label": "split",
                "direct_ok_count": 1,
                "bypass_ok_count": 2,
                "blocked_count": 1,
                "verdict_code": "desync_recommended"
              },
              "targets": [
                {
                  "id": "youtube_web",
                  "category": "youtube",
                  "label": "YouTube Web",
                  "host": "www.youtube.com",
                  "port": 443,
                  "status": "ok_with_desync",
                  "resolved_ip": "142.251.154.4",
                  "dns_ms": 12,
                  "dns_hijacked": false,
                  "tcp_ok": true,
                  "tcp_rtt_ms": 24,
                  "tls_ok": false,
                  "http_status": 301,
                  "http_dpi_redirect": false,
                  "body_probe_kb": 20,
                  "quic_ok": false,
                  "best_desync": "split",
                  "strategies": [
                    {"strategy": "split", "ok": true, "tls_rtt_ms": 95, "body_ok": true}
                  ],
                  "detail": "Bypassed with split"
                }
              ]
            }
        """.trimIndent()

        val parsed = BootfiJson.decodeFromString<AvailabilityDiagReportDto>(rustReportJson)
        assertTrue(parsed.ok)
        assertEquals(AvailabilityDiagMode.FULL, parsed.mode)
        assertEquals(TcpDesyncMode.SPLIT, parsed.summary.recommendedDesyncMode)
        assertEquals(1, parsed.targets.size)
        assertEquals(ServiceCheckStatus.OK_WITH_DESYNC, parsed.targets[0].status)
        assertEquals("split", parsed.targets[0].bestDesync)
        assertTrue(parsed.targets[0].strategies[0].ok)

        val rawSplitReq = BootfiJson.encodeToString(
            AvailabilityDiagRequestDto.serializer(),
            AvailabilityDiagRequestDto(
                mode = AvailabilityDiagMode.QUICK,
                compatProfile = NodeKind.LocalCompat(desyncMode = TcpDesyncMode.RAW_SPLIT),
            ),
        )
        assertTrue(rawSplitReq.contains("\"desync_mode\":\"raw_split\""))
    }

    @Test
    fun ipv6LinkDetector_rejectsLinkLocalAndRequiresDefaultRoute() {
        val linkLocal = InetAddress.getByName("fe80::1")
        val loopback = InetAddress.getByName("::1")
        val global = InetAddress.getByName("2001:4860:4860::8888")

        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(linkLocal, loopback), hasDefaultIpv6Route = true))
        assertFalse(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(global), hasDefaultIpv6Route = false))
        assertTrue(Ipv6LinkDetector.hasGlobalRoutableIpv6(listOf(linkLocal, global), hasDefaultIpv6Route = true))
    }

    @Test
    fun localCompatV3Fields_andCategoryRecommendations_roundtripJson() {
        val compat = NodeKind.LocalCompat(
            desyncMode = TcpDesyncMode.RAW_MULTI_SPLIT,
            tcpMss = 88,
            sniStrategyMap = mapOf(
                "youtube" to TcpDesyncMode.MSS_SPLIT,
                "discord.com" to TcpDesyncMode.RAW_SPLIT,
            ),
            telegramDcIps = mapOf(
                2 to "149.154.167.220",
                5 to "91.108.56.130",
            ),
        )
        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig(id = "lc", name = "LC", kind = compat),
                NodeConfig.directDefault(),
            ),
        )
        val json = BootfiJson.encodeToString(ProfileConfig.serializer(), profile)
        assertTrue(json.contains("\"desync_mode\":\"raw_multisplit\""))
        assertTrue(json.contains("\"tcp_mss\":88"))
        assertTrue(json.contains("\"mss_split\""))
        assertTrue(json.contains("\"telegram_dc_ips\""))

        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), json)
        val decodedCompat = decoded.nodes.first().kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, decodedCompat.desyncMode)
        assertEquals(88, decodedCompat.tcpMss)
        assertEquals(TcpDesyncMode.MSS_SPLIT, decodedCompat.sniStrategyMap["youtube"])
        assertEquals("149.154.167.220", decodedCompat.telegramDcIps[2])

        val reportJson = """
            {
              "ok": true,
              "mode": "full",
              "elapsed_ms": 2100,
              "summary": {
                "base_internet_ok": true,
                "recommended_desync_mode": "raw_multisplit",
                "recommended_strategy_label": "raw_multisplit",
                "recommended_category_modes": {
                  "youtube": "mss_split",
                  "discord": "raw_split"
                },
                "verdict_code": "desync_recommended"
              },
              "targets": []
            }
        """.trimIndent()
        val parsedReport = BootfiJson.decodeFromString(AvailabilityDiagReportDto.serializer(), reportJson)
        assertEquals(TcpDesyncMode.RAW_MULTI_SPLIT, parsedReport.summary.recommendedDesyncMode)
        assertEquals(TcpDesyncMode.MSS_SPLIT, parsedReport.summary.recommendedCategoryModes["youtube"])
        assertEquals(TcpDesyncMode.RAW_SPLIT, parsedReport.summary.recommendedCategoryModes["discord"])
    }

    @Test
    fun localCompatFormatters_parseAndFormatTelegramDcIps() {
        val parsed = LocalCompatFormatters.parseTelegramDcIps(
            " 5 : 91.108.56.130 ; 2:149.154.167.220, 0:1.1.1.1, 6:2.2.2.2, bad:3.3.3.3, 4:bad ip, 3: ",
        )
        assertEquals(2, parsed.size)
        assertEquals("149.154.167.220", parsed[2])
        assertEquals("91.108.56.130", parsed[5])
        assertEquals("2:149.154.167.220, 5:91.108.56.130", LocalCompatFormatters.formatTelegramDcIps(parsed))
    }

    @Test
    fun profileRepository_learnedNetworkStrategy_isolatedPerNetworkAndBounded() {
        assertNull(NetworkStrategyKey.fromNetworkState("other", emptyList()))
        assertNull(NetworkStrategyKey.fromNetworkState("", listOf("1.1.1.1")))

        val wifiKeyA = NetworkStrategyKey.fromNetworkState("wifi", listOf("192.168.1.1", "8.8.8.8"))!!
        val wifiKeyAReordered = NetworkStrategyKey.fromNetworkState("WIFI", listOf("8.8.8.8", "192.168.1.1"))!!
        val cellKey = NetworkStrategyKey.fromNetworkState("cellular", listOf("192.168.1.1", "8.8.8.8"))!!
        assertEquals(wifiKeyA, wifiKeyAReordered)
        assertTrue(wifiKeyA != cellKey)

        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        val wifiStrategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.RAW_MULTI_SPLIT,
            categoryModes = mapOf("youtube" to TcpDesyncMode.MSS_SPLIT),
            tcpMss = 88,
        )
        val cellStrategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.OOB,
            categoryModes = mapOf("discord" to TcpDesyncMode.OOB),
            tcpMss = null,
        )
        repo.saveLearnedNetworkStrategy(wifiKeyA, wifiStrategy)
        repo.saveLearnedNetworkStrategy(cellKey, cellStrategy)
        assertEquals(wifiStrategy, repo.loadLearnedNetworkStrategy(wifiKeyA))
        assertEquals(cellStrategy, repo.loadLearnedNetworkStrategy(cellKey))

        for (i in 1..20) {
            val k = NetworkStrategyKey.fromNetworkState("wifi", listOf("10.0.0.$i"))!!
            repo.saveLearnedNetworkStrategy(k, LearnedNetworkStrategy(desyncMode = TcpDesyncMode.RAW_SPLIT))
        }
        // Earliest inserted keys beyond 16-entry LRU capacity are evicted.
        assertNull(repo.loadLearnedNetworkStrategy(wifiKeyA))
        val newest = NetworkStrategyKey.fromNetworkState("wifi", listOf("10.0.0.20"))!!
        assertNotNull(repo.loadLearnedNetworkStrategy(newest))
    }

    @Test
    fun adaptiveCellularMtuPreservesWifiAndClampsCellular() {
        assertEquals(1420, AdaptiveMtuPolicy.effectiveTunMtu(1420, "wifi", hasIpv6 = true, hasNat64 = false))
        assertEquals(1420, AdaptiveMtuPolicy.effectiveTunMtu(1420, "ethernet", hasIpv6 = false, hasNat64 = false))
        assertEquals(1360, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = false, hasNat64 = false))
        assertEquals(1280, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = true, hasNat64 = false))
        assertEquals(1280, AdaptiveMtuPolicy.effectiveTunMtu(1420, "cellular", hasIpv6 = false, hasNat64 = true))
        assertEquals(1240, AdaptiveMtuPolicy.effectiveTunMtu(1240, "cellular", hasIpv6 = true, hasNat64 = false))
    }

    @Test
    fun autonomousPlannerResetsStaleModeAndAppliesReportWithMss() {
        val base = BootfiDefaultPresets.defaultServicesProfile()
        assertTrue(AutonomousStrategyPlanner.hasManagedLocalCompat(base))

        val explicitNodes = base.nodes.map { n ->
            val k = n.kind as? NodeKind.LocalCompat ?: return@map n
            n.copy(kind = k.copy(desyncMode = TcpDesyncMode.OOB, tcpMss = 88))
        }
        val explicitProf = base.copy(nodes = explicitNodes)
        val resetNodes = AutonomousStrategyPlanner.resetLocalCompatToAuto(explicitProf)
        resetNodes.mapNotNull { it.kind as? NodeKind.LocalCompat }.forEach {
            assertEquals(TcpDesyncMode.AUTO, it.desyncMode)
            assertTrue(it.sniStrategyMap.isEmpty())
            assertNull(it.tcpMss)
        }

        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3100,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.MSS_SPLIT,
                recommendedStrategyLabel = "mss_split",
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.MSS_SPLIT,
                    "telegram" to TcpDesyncMode.OOB,
                ),
                directOkCount = 1,
                bypassOkCount = 2,
                blockedCount = 1,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "mss_split",
                    tlsRttMs = 95,
                ),
                ServiceTargetReportDto(
                    id = "telegram_dc2_ip",
                    category = "telegram",
                    label = "Telegram DC2 IP",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS Gateway",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                    tlsRttMs = 120,
                ),
            ),
        )
        val (appliedNodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = explicitProf,
            report = report,
            nowMs = 1_700_000_000_000L,
        )
        assertEquals(TcpDesyncMode.MSS_SPLIT, learned.desyncMode)
        assertEquals(88, learned.tcpMss)
        // Raw telegram_dc2_ip IP block is ignored because telegram_ws2 succeeded.
        assertEquals(0, learned.blockedCount)
        assertEquals("mss_split", learned.serviceStatuses["youtube"])
        assertEquals("raw_oob", learned.serviceStatuses["telegram"])
        val firstCompat = appliedNodes.first().kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.MSS_SPLIT, firstCompat.desyncMode)
        assertEquals(88, firstCompat.tcpMss)
    }

    @Test
    fun profileRepositoryPersistsStrategyControlModeAndLearnedMetadata() {
        val repo = ProfileRepository(InMemoryProfileStorage(), "org.bootfi.android")
        assertEquals(StrategyControlMode.AUTONOMOUS, repo.getStrategyControlMode())
        repo.setStrategyControlMode(StrategyControlMode.MANUAL)
        assertEquals(StrategyControlMode.MANUAL, repo.getStrategyControlMode())
        repo.setStrategyControlMode(StrategyControlMode.AUTONOMOUS)
        assertEquals(StrategyControlMode.AUTONOMOUS, repo.getStrategyControlMode())

        val strategy = LearnedNetworkStrategy(
            desyncMode = TcpDesyncMode.OOB,
            categoryModes = mapOf("youtube" to TcpDesyncMode.RAW_SPLIT),
            updatedAtMs = 123456L,
            elapsedMs = 2400,
            bypassOkCount = 4,
            serviceStatuses = mapOf("youtube" to "raw_split", "telegram" to "ws"),
        )
        repo.saveLearnedNetworkStrategy("cellular:abc123", strategy)
        assertEquals(1, repo.listLearnedNetworkStrategies().size)
        assertEquals("ws", repo.loadLearnedNetworkStrategy("cellular:abc123")?.serviceStatuses?.get("telegram"))
        repo.clearLearnedNetworkStrategies()
        assertTrue(repo.listLearnedNetworkStrategies().isEmpty())
    }

    @Test
    fun errorTranslator_localizesValidationAndTransportErrorsInRussianAndEnglish() {
        val ruInvalidMtu = BootfiErrorTranslator.translateValidation("invalid_mtu", "MTU must be 1280..9000", isRussian = true)
        assertTrue(ruInvalidMtu.contains("MTU"))
        assertTrue(ruInvalidMtu.contains("1280"))

        val enInvalidMtu = BootfiErrorTranslator.translateValidation("invalid_mtu", "MTU must be 1280..9000", isRussian = false)
        assertEquals("MTU must be 1280..9000", enInvalidMtu)

        assertEquals(
            "Все целевые сервисы заблокированы сетью",
            BootfiErrorTranslator.translateError("all_services_blocked", isRussian = true),
        )
        assertEquals(
            "All target services are unreachable",
            BootfiErrorTranslator.translateError("all_services_blocked", isRussian = false),
        )
        assertEquals(
            "Частичная доступность (2/4 сервисов)",
            BootfiErrorTranslator.translateError("partial:2/4", isRussian = true),
        )
        assertEquals(
            "Partial access (2/4 services)",
            BootfiErrorTranslator.translateError("partial:2/4", isRussian = false),
        )
        assertTrue(
            BootfiErrorTranslator.translateError("Bypassed with hybrid_mss_oob", isRussian = true)
                .contains("hybrid_mss_oob"),
        )
        assertTrue(
            BootfiErrorTranslator.translateError("TLS handshake failed: unexpected EOF", isRussian = true)
                .contains("TLS"),
        )
    }

    @Test
    fun autoTunePlanner_appliesProgressEventsAndNeverLoopsOnCarrierPartial() {
        val initial = AutoTuneSnapshot(
            controlMode = StrategyControlMode.AUTONOMOUS,
            phase = AutoTunePhase.PROBING,
        )
        val afterYoutube = AutonomousStrategyPlanner.applyProgressEvent(
            initial,
            DiagProgressEventDto(
                stage = "wave2_service",
                progressPct = 42,
                elapsedMs = 3100,
                category = "youtube",
                targetId = "youtube_web",
                status = "ok_desync",
                strategy = "hybrid_mss_oob",
                rttMs = 88,
                detail = "Bypassed with hybrid_mss_oob",
            ),
        )
        assertEquals(42, afterYoutube.progressPct)
        assertEquals("wave2_service", afterYoutube.currentStage)
        assertEquals(3100, afterYoutube.probingElapsedMs)
        val ytBadge = afterYoutube.services.first { it.category == "youtube" }
        assertEquals("hybrid_mss_oob", ytBadge.status)
        assertFalse(ytBadge.isProbing)
        assertEquals(88, ytBadge.rttMs)

        // Later raw block on another target in the same passing category must NOT clobber the passing badge.
        val afterSecondaryBlock = AutonomousStrategyPlanner.applyProgressEvent(
            afterYoutube,
            DiagProgressEventDto(
                stage = "wave2_service",
                progressPct = 55,
                elapsedMs = 4200,
                category = "youtube",
                targetId = "youtube_googlevideo",
                status = "blocked",
            ),
        )
        assertEquals("hybrid_mss_oob", afterSecondaryBlock.services.first { it.category == "youtube" }.status)

        val partialCarrierReport = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = true, blockedCount = 1),
        )
        assertFalse(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(partialCarrierReport))

        val offlineReport = AvailabilityDiagReportDto(
            ok = true,
            summary = AvailabilityDiagSummaryDto(baseInternetOk = false, blockedCount = 4),
        )
        assertTrue(AutonomousStrategyPlanner.shouldAutoRetryAfterReport(offlineReport))

        val cancelled = AutonomousStrategyPlanner.applyProgressEvent(
            afterSecondaryBlock,
            DiagProgressEventDto(stage = "cancelled", progressPct = 55, elapsedMs = 4300),
        )
        assertEquals(AutoTunePhase.IDLE, cancelled.phase)
    }

    @Test
    fun autoTunePlanner_propagatesRecommendedTelegramDcIpsAndMss() {
        val prof = BootfiDefaultPresets.defaultServicesProfile()
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.TTL2_DISORDER_MSS,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.HYBRID_MSS_OOB,
                    "telegram" to TcpDesyncMode.OOB,
                ),
                recommendedTelegramDcIps = mapOf(2 to "149.154.167.220", 4 to "149.154.167.220"),
                bypassOkCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "hybrid_mss_oob",
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
            ),
        )
        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = report,
            nowMs = 1_700_000_000_500L,
        )
        assertEquals(104, learned.tcpMss)
        assertEquals(mapOf(2 to "149.154.167.220", 4 to "149.154.167.220"), learned.telegramDcIps)
        val firstCompat = nodes.first().kind as NodeKind.LocalCompat
        assertEquals("149.154.167.220", firstCompat.telegramDcIps[2])
        assertEquals(104, firstCompat.tcpMss)
    }

    @Test
    fun probeNodeResponse_parsesRealServiceReachabilityChecks() {
        val rawJson = """
            {
              "ok": true,
              "rtt_ms": 94,
              "tcp": true,
              "udp": false,
              "ipv4": true,
              "ipv6": false,
              "encrypted": false,
              "remote_dns": false,
              "service_checks": [
                {"service": "YouTube", "host": "www.youtube.com", "ok": true, "rtt_ms": 94, "strategy": "hybrid_mss_oob", "detail": "Bypassed with hybrid_mss_oob"},
                {"service": "Telegram WS", "host": "kws2.web.telegram.org", "ok": false, "detail": "All Telegram WS gateway endpoints unreachable"}
              ]
            }
        """.trimIndent()
        val decoded = BootfiJson.decodeFromString(ProbeNodeResponseDto.serializer(), rawJson)
        assertTrue(decoded.ok)
        assertEquals(94, decoded.rttMs)
        assertEquals(2, decoded.serviceChecks.size)
        assertEquals("YouTube", decoded.serviceChecks[0].service)
        assertTrue(decoded.serviceChecks[0].ok)
        assertEquals("hybrid_mss_oob", decoded.serviceChecks[0].strategy)
        assertFalse(decoded.serviceChecks[1].ok)
    }

    @Test
    fun mobileDesyncModes_partialFallbackPreservesCategoryWinnersAndTranslatesTelegramBlocks() {
        for (mode in listOf(
            TcpDesyncMode.SPLIT1_OOB_SNI,
            TcpDesyncMode.OOB_POS1,
            TcpDesyncMode.FAKE_TTL_TLSREC,
            TcpDesyncMode.FAKE_TTL_OOB,
            TcpDesyncMode.SPLIT1_DISORDER_SNI,
            TcpDesyncMode.DISORDER1_TLSREC_SNI,
            TcpDesyncMode.HOST_FAKE_SPLIT,
            TcpDesyncMode.FAKE_TTL3_TLSREC_OOB,
            TcpDesyncMode.MULTI_DISORDER_SNI,
            TcpDesyncMode.WINCLAMP_MSS_DISORDER,
            TcpDesyncMode.EARLY_TWO,
            TcpDesyncMode.EARLY_FOUR,
            TcpDesyncMode.EARLY_NAME,
            TcpDesyncMode.EARLY_TWO_PACED,
            TcpDesyncMode.EARLY_FOUR_PACED,
            TcpDesyncMode.EARLY_NAME_PACED,
        )) {
            val encoded = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decoded = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encoded)
            assertEquals(mode, decoded)
        }

        val winClampReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.WINCLAMP_MSS_DISORDER,
                recommendedCategoryModes = mapOf("youtube" to TcpDesyncMode.WINCLAMP_MSS_DISORDER),
                bypassOkCount = 1,
                blockedCount = 0,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "winclamp_mss_disorder",
                ),
            ),
        )
        val (winNodes, winLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = BootfiDefaultPresets.defaultServicesProfile(),
            report = winClampReport,
            nowMs = 1_700_000_000_800L,
        )
        assertEquals(88, winLearned.tcpMss)
        assertEquals(88, (winNodes.first().kind as NodeKind.LocalCompat).tcpMss)

        val prof = BootfiDefaultPresets.defaultServicesProfile()
        val partialReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 9200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.OOB,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.OOB,
                ),
                bypassOkCount = 1,
                blockedCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                    detail = "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — external node required",
                ),
            ),
        )
        val (nodes, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = partialReport,
            nowMs = 1_700_000_000_900L,
        )
        assertEquals(TcpDesyncMode.AUTO, learned.desyncMode)
        assertEquals(TcpDesyncMode.OOB, learned.categoryModes["youtube"])
        assertEquals(TcpDesyncMode.AUTO, (nodes.first().kind as NodeKind.LocalCompat).desyncMode)
        assertEquals(TcpDesyncMode.OOB, (nodes.first().kind as NodeKind.LocalCompat).sniStrategyMap["youtube"])

        val ruBlock = BootfiErrorTranslator.translateError(
            "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — set Telegram WS Relay (CF Worker) or external node",
            isRussian = true,
        )
        assertTrue(ruBlock.contains("443/5222/80"))
        assertTrue(ruBlock.contains("Telegram WS Relay"))

        val ruAltPort = BootfiErrorTranslator.translateError(
            "TCP 443 blocked; Telegram MTProto port 5222 reachable (149.154.167.50)",
            isRussian = true,
        )
        assertTrue(ruAltPort.contains("5222"))

        // Home Wi-Fi regression: all 4 core categories pass -> secondary skipped/failed targets
        // (e.g. youtube_cdn/whatsapp_web/github_web) MUST NOT cause PARTIAL or force global AUTO.
        val homeAllCategoriesPassReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 10920,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                recommendedDesyncMode = TcpDesyncMode.OOB,
                recommendedCategoryModes = mapOf(
                    "youtube" to TcpDesyncMode.OOB,
                    "discord" to TcpDesyncMode.SPLIT,
                ),
                directOkCount = 2,
                bypassOkCount = 2,
                blockedCount = 2,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
                ServiceTargetReportDto(
                    id = "youtube_thumbs",
                    category = "youtube",
                    label = "YouTube Thumbs",
                    host = "i.ytimg.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.web.telegram.org",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "split",
                ),
                ServiceTargetReportDto(
                    id = "discord_gw",
                    category = "discord",
                    label = "Discord GW",
                    host = "gateway.discord.gg",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
                ServiceTargetReportDto(
                    id = "whatsapp_chat",
                    category = "whatsapp",
                    label = "WhatsApp",
                    host = "e1.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
                ServiceTargetReportDto(
                    id = "github_web",
                    category = "reference",
                    label = "GitHub",
                    host = "github.com",
                    port = 443,
                    status = ServiceCheckStatus.DPI_TLS_BLOCK,
                ),
            ),
        )
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(homeAllCategoriesPassReport))
        val (homeNodes, homeLearned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = homeAllCategoriesPassReport,
            nowMs = 1_700_000_001_000L,
        )
        assertEquals(0, homeLearned.blockedCount)
        assertEquals(TcpDesyncMode.OOB, homeLearned.desyncMode)
        assertEquals(TcpDesyncMode.OOB, (homeNodes.first().kind as NodeKind.LocalCompat).desyncMode)

        // Verify telegram_ws_relay_url JSON serialization roundtrip on NodeKind.LocalCompat
        val relayCompat = NodeKind.LocalCompat(
            telegramWsBridge = true,
            telegramWsRelayUrl = "https://tg.example.workers.dev",
        )
        val relayJson = BootfiJson.encodeToString(NodeKind.serializer(), relayCompat)
        assertTrue(relayJson.contains("telegram_ws_relay_url"))
        val decodedRelay = BootfiJson.decodeFromString(NodeKind.serializer(), relayJson) as NodeKind.LocalCompat
        assertEquals("https://tg.example.workers.dev", decodedRelay.telegramWsRelayUrl)
    }

    @Test
    fun cfProxyDomainUpdater_decoderListParserFormattersAndAutoTuneIntegration() {
        assertEquals("pclead.co.uk", CfProxyDomainUpdater.decodeShiftedCfDomain("virkgj.com"))
        assertEquals("offshor.co.uk", CfProxyDomainUpdater.decodeShiftedCfDomain("vmmzovy.com"))

        val parsedUpstream = CfProxyDomainUpdater.parseUpstreamDomainList(
            """
            # comment
            virkgj.com
            https://Custom-Edge.example.org/apiws
            kws2.web.telegram.org
            162.159.136.232
            virkgj.com
            """.trimIndent(),
        )
        assertEquals(listOf("pclead.co.uk", "custom-edge.example.org"), parsedUpstream)

        val formatted = LocalCompatFormatters.formatCfProxyDomains(
            LocalCompatFormatters.parseCfProxyDomains(" Custom.CO.UK, web.telegram.org ; https://edge2.example.net/ws "),
        )
        assertEquals("custom.co.uk, edge2.example.net", formatted)

        // Backward compatibility: legacy LocalCompat JSON without new CF proxy keys defaults safely.
        val legacyJson = """{"type":"local_compat","telegram_ws_bridge":true}"""
        val legacyCompat = BootfiJson.decodeFromString(NodeKind.serializer(), legacyJson) as NodeKind.LocalCompat
        assertTrue(legacyCompat.telegramWsBridge)
        assertTrue(legacyCompat.telegramCfProxyEnabled)
        assertTrue(legacyCompat.telegramCfProxyWs80)
        assertTrue(legacyCompat.telegramCfProxyDomains.isEmpty())

        // AutoTunePlanner marks Telegram GREEN with cf_ws80 when direct DC IP is L3-blocked.
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "compat_messengers",
                    name = "Messengers",
                    enabled = true,
                    priority = 30,
                    kind = NodeKind.LocalCompat(telegramWsBridge = true),
                ),
            ),
        )
        val cfWinningReport = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.QUICK,
            elapsedMs = 4200,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                telegramIpBlocked = false,
                directOkCount = 1,
                bypassOkCount = 3,
                blockedCount = 1,
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "youtube_web",
                    category = "youtube",
                    label = "YouTube",
                    host = "www.youtube.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "raw_oob",
                ),
                ServiceTargetReportDto(
                    id = "telegram_dc2_ip",
                    category = "telegram",
                    label = "Telegram DC2 IP",
                    host = "149.154.167.50",
                    port = 443,
                    status = ServiceCheckStatus.IP_TCP_BLOCKED,
                ),
                ServiceTargetReportDto(
                    id = "telegram_ws2",
                    category = "telegram",
                    label = "Telegram WS",
                    host = "kws2.pclead.co.uk",
                    port = 80,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    resolvedIp = "162.159.136.232",
                    tlsRttMs = 295,
                    bestDesync = "cf_ws80",
                    detail = "CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)",
                ),
                ServiceTargetReportDto(
                    id = "discord_web",
                    category = "discord",
                    label = "Discord",
                    host = "discord.com",
                    port = 443,
                    status = ServiceCheckStatus.OK_WITH_DESYNC,
                    bestDesync = "split1_oob_sni",
                ),
                ServiceTargetReportDto(
                    id = "whatsapp_chat",
                    category = "whatsapp",
                    label = "WhatsApp",
                    host = "e1.whatsapp.net",
                    port = 443,
                    status = ServiceCheckStatus.OK_DIRECT,
                ),
            ),
        )
        assertEquals(0, AutonomousStrategyPlanner.effectiveBlockedCount(cfWinningReport))
        val badges = AutonomousStrategyPlanner.buildServiceBadges(cfWinningReport, null, prof)
        val tgBadge = badges.first { it.category == "telegram" }
        assertEquals("cf_ws80", tgBadge.status)
        assertEquals("162.159.136.232", tgBadge.gatewayIp)
        val (_, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(
            profile = prof,
            report = cfWinningReport,
            nowMs = 1_700_000_002_000L,
        )
        assertTrue(learned.telegramDcIps.isEmpty())
        assertTrue(
            BootfiErrorTranslator.translateError(
                "CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)",
                isRussian = true,
            ).contains("Cloudflare Proxy работает"),
        )
    }

    @Test
    fun lockPicker_roundTripsNewModesAndThreeLayerDiagnosis() {
        for (mode in listOf(
            TcpDesyncMode.EARLY_TWO_HOLD,
            TcpDesyncMode.EARLY_NAME_HOLD,
            TcpDesyncMode.TLSREC_MICRO_16,
            TcpDesyncMode.TLSREC_MICRO_SNI_OOB,
            TcpDesyncMode.DISORDER_SNI_HOLD,
            TcpDesyncMode.FAKE_TTL_EARLY_NAME,
        )) {
            val encoded = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decoded = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encoded)
            assertEquals(mode, decoded)
        }

        val lockState = LockLayerStateDto(
            whitelistBlocked = true,
            whitelistBypass = "cf_clean_edge:172.67.0.1:2053",
            tspuBlocked = true,
            tspuKind = "tls_sni",
            tspuBypass = "early_name_hold",
            targetSiteBlocked = true,
            targetSiteKind = "geo_block",
            targetSiteBypass = "wss_relay:relay-1",
            unlocked = true,
        )
        assertTrue(lockState.allThreeLayers)
        assertEquals(3, lockState.activeLayersCount)

        val resolved = ResolvedDomainStrategy(
            method = DomainStrategyMethod.WSS_RELAY,
            rootCause = BlockRootCause.BOTH_PATH_AND_SERVICE,
            proxyNodeId = "relay-1",
            activeLayers = listOf(LockLayer.WHITELIST, LockLayer.TSPU, LockLayer.TARGET_SITE),
            outerDesyncMode = TcpDesyncMode.EARLY_NAME_HOLD,
            edgeIpOverride = "172.67.0.1",
            edgePortOverride = 2053,
        )
        val report = AvailabilityDiagReportDto(
            ok = true,
            mode = AvailabilityDiagMode.FULL,
            elapsedMs = 3100,
            summary = AvailabilityDiagSummaryDto(
                baseInternetOk = true,
                whitelistActive = true,
                bypassOkCount = 1,
                layeredUnlockCount = 1,
                verdictCode = "desync_recommended",
                resolvedServiceStrategies = mapOf("pack_ai:chatgpt" to resolved),
            ),
            targets = listOf(
                ServiceTargetReportDto(
                    id = "chatgpt_api",
                    category = "chatgpt",
                    label = "ChatGPT",
                    host = "api.openai.com",
                    port = 2053,
                    status = ServiceCheckStatus.OK_VIA_RELAY,
                    proxyNodeId = "relay-1",
                    winningMethod = DomainStrategyMethod.WSS_RELAY,
                    bestDesync = "CF Relay",
                    lockDiagnosis = lockState,
                ),
            ),
        )
        val reportJson = BootfiJson.encodeToString(AvailabilityDiagReportDto.serializer(), report)
        val parsed = BootfiJson.decodeFromString(AvailabilityDiagReportDto.serializer(), reportJson)
        assertEquals(report, parsed)

        val relayNode = NodeConfig(
            id = "relay-1",
            name = "CF Relay",
            enabled = true,
            priority = 10,
            kind = NodeKind.WssRelay(url = "wss://relay.example.com/tunnel"),
        )
        val prof = ProfileConfig(
            nodes = listOf(relayNode),
            domainProfiles = DomainProfileDefaults.defaultDomainProfiles().map {
                if (it.id == DomainProfileDefaults.PACK_AI_ID) it.copy(enabled = true) else it
            },
        )
        val (_, learned) = AutonomousStrategyPlanner.buildLearnedAndNodesFromReport(prof, parsed, 1_700_000_010_000L)
        assertTrue(learned.whitelistActive)
        assertEquals(1, learned.layeredUnlockCount)
        assertEquals(TcpDesyncMode.EARLY_NAME_HOLD, learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.outerDesyncMode)
        assertEquals("172.67.0.1", learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.edgeIpOverride)
        assertEquals(2053, learned.resolvedServiceStrategies["pack_ai:chatgpt"]?.edgePortOverride)

        val badges = AutonomousStrategyPlanner.buildServiceBadges(parsed, learned, prof)
        val chatgptBadge = badges.first { it.category == "chatgpt" }
        assertEquals(lockState, chatgptBadge.lockDiagnosis)
    }

    @Test
    fun xhttpAndXdriveNodesAndTurn3DesyncModesRoundTripJson() {
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "xhttp-1",
                    name = "XHTTP Relay",
                    enabled = true,
                    priority = 11,
                    kind = NodeKind.XhttpRelay(
                        url = "https://up.example.com/xhttp",
                        downloadUrl = "https://cdn.example.com/dn",
                        desyncMode = TcpDesyncMode.EARLY_TWO_OOB,
                    ),
                ),
                NodeConfig(
                    id = "xdrive-1",
                    name = "XDRIVE Relay",
                    enabled = true,
                    priority = 12,
                    kind = NodeKind.XdriveRelay(
                        putUrlTemplate = "https://store.example.com/up/{slot}",
                        getUrlTemplate = "https://store.example.com/dn/{slot}",
                        deleteUrlTemplate = "https://store.example.com/dn/{slot}",
                        desyncMode = TcpDesyncMode.STMS_TINY_SPLIT,
                        slotCount = 8,
                    ),
                ),
            ),
        )
        val json = BootfiJson.encodeToString(ProfileConfig.serializer(), prof)
        val decoded = BootfiJson.decodeFromString(ProfileConfig.serializer(), json)
        assertEquals(prof, decoded)

        for (mode in listOf(
            TcpDesyncMode.EARLY_TWO_OOB,
            TcpDesyncMode.TLSREC_MICRO_8,
            TcpDesyncMode.TLSREC_RAND_MICRO,
            TcpDesyncMode.TLSREC_SNI_SPLIT_HOLD,
            TcpDesyncMode.FAKE_TTL_MICRO_SNI,
            TcpDesyncMode.STMS_TINY_SPLIT,
            TcpDesyncMode.DISORDER_EARLY_TWO_OOB,
            TcpDesyncMode.HTTP_HOST_MICRO_SPLIT,
        )) {
            val encodedMode = BootfiJson.encodeToString(TcpDesyncMode.serializer(), mode)
            val decodedMode = BootfiJson.decodeFromString(TcpDesyncMode.serializer(), encodedMode)
            assertEquals(mode, decodedMode)
        }
    }

    @Test
    fun awg2AndAdvancedNodeKindsRespectConsentMaskAndRoundTrip() {
        val validAwg = NodeKind.AmneziaWgConfig(
            jc = 2,
            jmin = 20,
            jmax = 40,
            s1 = 10,
            s2 = 20,
            s3 = 6,
            s4 = 4,
            h1 = 1000L,
            h1Max = 1050L,
            h2 = 2000L,
            h2Max = 2050L,
            h3 = 3000L,
            h3Max = 3050L,
            h4 = 4000L,
            h4Max = 4050L,
            i1 = "<b 0xc000000001><r 8>",
        )
        assertNull(validAwg.validate())
        assertNotNull(validAwg.copy(h2 = 1040L).validate())

        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "wasm-1",
                    name = "WASM",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.WasmTransport(
                        upstreamUrl = "wss://water.example.com/ws",
                        moduleBase64 = "AGFzbQEAAAA=",
                        signatureHex = "aa".repeat(64),
                        trustedSignerPubkeysHex = listOf("bb".repeat(32)),
                    ),
                ),
                NodeConfig(
                    id = "pool-1",
                    name = "Pool",
                    enabled = true,
                    priority = 11,
                    kind = NodeKind.ProxyPool(
                        sourceUrl = "https://pool.example.com/list.txt",
                        poolKind = NodeKind.ProxyPoolKind.EDGE_TUNNEL,
                        workerUrl = "wss://worker.example.com/ws",
                    ),
                ),
                NodeConfig(
                    id = "dnst-1",
                    name = "DNS Tunnel",
                    enabled = true,
                    priority = 12,
                    kind = NodeKind.DnsTunnel(
                        domain = "t.example.com",
                        resolver = "https://dns.quad9.net/dns-query",
                        transport = NodeKind.DnsTunnelTransport.DOH,
                        serverPubkeyHex = "cc".repeat(32),
                    ),
                ),
            ),
        )
        val round = BootfiJson.decodeFromString(
            ProfileConfig.serializer(),
            BootfiJson.encodeToString(ProfileConfig.serializer(), prof),
        )
        assertEquals(prof, round)

        // Default consents keep all three disabled at runtime without mutating stored profile.
        val maskedDefault = ProfileSanitizer.applyConsentMask(prof, PrivacyConsentState())
        assertTrue(maskedDefault.nodes.none { it.enabled })
        assertTrue(prof.nodes.all { it.enabled })

        val granted = ProfileSanitizer.applyConsentMask(
            prof,
            PrivacyConsentState(
                allowSignedWasmTransports = true,
                allowExternalProxyScrapers = true,
                allowDnsTunneling = true,
            ),
        )
        assertTrue(granted.nodes.all { it.enabled })
    }

    @Test
    fun configParsers_importsAmneziaWg31RangesAndCpsAndRejectsOverlaps() {
        val conf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.10.0.2/32
            MTU = 1280
            Jc = 5
            Jmin = 40
            Jmax = 80
            S1 = 30
            S2 = 45
            S3 = 12
            S4 = 8
            H1 = 1000-1999
            H2 = 2000-2999
            H3 = 3000-3999
            H4 = 4000-4999
            I1 = <b 0xc0ffee> <t> <r 8>
            I2 = <rc 4><rd 2>

            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            Endpoint = vpn.example.com:51820
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
        val parsed = ConfigParsers.parseWireGuardConf(conf).getOrThrow()
        val wg = parsed.node.kind as NodeKind.WireGuard
        val awg = requireNotNull(wg.obfuscation)
        assertEquals(12, awg.s3)
        assertEquals(8, awg.s4)
        assertEquals(1000L, awg.h1)
        assertEquals(1999L, awg.h1Max)
        assertEquals(4000L, awg.h4)
        assertEquals(4999L, awg.h4Max)
        assertEquals("<b 0xc0ffee> <t> <r 8>", awg.i1)
        assertEquals("<rc 4><rd 2>", awg.i2)
        assertNull(awg.i3)

        val overlapConf = conf.replace("H2 = 2000-2999", "H2 = 1500-2999")
        assertTrue(ConfigParsers.parseWireGuardConf(overlapConf).isFailure)
    }

    @Test
    fun configParsers_importsVlessRealityAndXhttpAndPreservesLegacyCanonicalJson() {
        val realityUri =
            "vless://01020304-0506-0708-090a-0b0c0d0e0f10@203.0.113.5:443?security=reality&pbk=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI&sid=aabbccdd&fp=firefox&sni=cover.example.com&sni_push_out=1&type=xhttp&mode=stream-one&path=%2Fx&host=cdn.example.com#MyReality"
        val parsed = ConfigParsers.parseProxyUri(realityUri).getOrThrow()
        val vless = parsed.node.kind as NodeKind.Vless
        assertEquals("203.0.113.5", vless.host)
        assertEquals(443, vless.port)
        assertEquals(NodeKind.VlessTransport.XHTTP, vless.transport)
        assertEquals(NodeKind.XhttpMode.STREAM_ONE, vless.xhttpMode)
        assertEquals(NodeKind.TlsFingerprintPreset.FIREFOX, vless.fingerprint)
        assertTrue(vless.sniPushOut)
        assertEquals("aabbccdd", vless.realityShortIdHex)
        assertEquals("cover.example.com", vless.sni)
        assertEquals("/x", vless.path)
        assertEquals("cdn.example.com", vless.hostHeader)
        assertEquals("01020304-0506-0708-090a-0b0c0d0e0f10", parsed.secrets[vless.uuidRef])
        assertEquals("MyReality", parsed.node.name)

        // Legacy canonical JSON must omit newly added default fields on existing NodeKind types.
        val wssJson = BootfiJson.encodeToString(
            NodeKind.serializer(),
            NodeKind.WssRelay(url = "wss://relay.example.com/ws"),
        )
        assertFalse(wssJson.contains("backup_urls"))
        val xhttpJson = BootfiJson.encodeToString(
            NodeKind.serializer(),
            NodeKind.XhttpRelay(url = "https://x.example.com/up"),
        )
        assertFalse(xhttpJson.contains("backup_urls"))
        assertFalse(xhttpJson.contains("http2"))
        assertFalse(xhttpJson.contains("h2_header_fragmentation"))
        val poolJson = BootfiJson.encodeToString(
            NodeKind.serializer(),
            NodeKind.ProxyPool(sourceUrl = "https://pool.example.com/list.txt"),
        )
        assertFalse(poolJson.contains("vless_uuid_ref"))

        // Full Vless round-trip.
        val round = BootfiJson.decodeFromString(
            NodeKind.serializer(),
            BootfiJson.encodeToString(NodeKind.serializer(), vless),
        )
        assertEquals(vless, round)
    }

    @Test
    fun configParsers_importsWave3Hy2TrustTunnelAndAnyTlsAndRoundTripsWarp() {
        val hy2 = ConfigParsers.parseProxyUri(
            "hy2://secret@198.51.100.7:443?sni=edge.example.com&obfs=salamander&obfs-password=salpw&mport=20000-20099&pinsha256=" +
                "aa".repeat(32) + "#Hy2Node",
        ).getOrThrow()
        val hy2k = hy2.node.kind as NodeKind.Hysteria2
        assertEquals("198.51.100.7", hy2k.host)
        assertEquals("20000-20099", hy2k.portHopping)
        assertEquals("secret", hy2.secrets[hy2k.passwordRef])
        assertEquals("salpw", hy2.secrets[requireNotNull(hy2k.salamanderPasswordRef)])
        assertEquals(hy2k, BootfiJson.decodeFromString(NodeKind.serializer(), BootfiJson.encodeToString(NodeKind.serializer(), hy2k)))

        val tt = ConfigParsers.parseProxyUri("tt://alice:pass@198.51.100.8:443?proto=http3&sni=tt.example.com#TT").getOrThrow()
        val ttk = tt.node.kind as NodeKind.TrustTunnel
        assertEquals(NodeKind.TrustTunnelProtocol.HTTP3, ttk.protocol)
        assertEquals("alice", ttk.username)
        assertEquals("pass", tt.secrets[requireNotNull(ttk.passwordRef)])

        val at = ConfigParsers.parseProxyUri("anytls://atpw@198.51.100.9:443?sni=at.example.com&padding=0%3D30-60#AT").getOrThrow()
        val atk = at.node.kind as NodeKind.AnyTls
        assertEquals("atpw", at.secrets[atk.passwordRef])
        assertEquals("0=30-60", atk.paddingScheme)

        val warp = NodeKind.Warp(
            mode = NodeKind.WarpMode.MASQUE_H3,
            endpointHost = "162.159.192.1",
            endpointPort = 443,
            localIpv4 = "172.16.0.2/32",
        )
        assertEquals(warp, BootfiJson.decodeFromString(NodeKind.serializer(), BootfiJson.encodeToString(NodeKind.serializer(), warp)))
    }

    @Test
    fun configParsers_importsTurnAndPreservesWave4LegacyCanonicalJson() {
        val turn = ConfigParsers.parseProxyUri("turns://u1:pw1@turn.example.com:5349?peer=203.0.113.5:51820#MyTURN").getOrThrow()
        val tk = turn.node.kind as NodeKind.TurnRelay
        assertEquals(NodeKind.TurnTransport.TLS, tk.transport)
        assertEquals(5349, tk.port)
        assertEquals("u1", tk.username)
        assertEquals("pw1", turn.secrets[tk.passwordRef])

        val legacyXdrive = BootfiJson.encodeToString(
            NodeKind.serializer(),
            NodeKind.XdriveRelay(
                putUrlTemplate = "https://s.example.com/up/{slot}",
                getUrlTemplate = "https://s.example.com/dn/{slot}",
            ),
        )
        assertFalse(legacyXdrive.contains("storage_mode"))
        assertFalse(legacyXdrive.contains("s3_region"))
        assertFalse(legacyXdrive.contains("server_pubkey_hex"))

        val legacyDnst = BootfiJson.encodeToString(
            NodeKind.serializer(),
            NodeKind.DnsTunnel(
                domain = "t.example.com",
                resolver = "https://1.1.1.1/dns-query",
                serverPubkeyHex = "cc".repeat(32),
            ),
        )
        assertFalse(legacyDnst.contains("resolvers"))
        assertFalse(legacyDnst.contains("record_type"))
        assertFalse(legacyDnst.contains("protocol"))

        val sfu = NodeKind.WebRtcSfu(
            signalingUrl = "wss://sfu.example.com/rtc",
            mode = NodeKind.WebRtcSfuMode.LIVE_KIT_WS,
            peerPubkeyHex = "dd".repeat(32),
            framePacingMs = 20,
        )
        assertEquals(sfu, BootfiJson.decodeFromString(NodeKind.serializer(), BootfiJson.encodeToString(NodeKind.serializer(), sfu)))
    }

    @Test
    fun wave5_signedBootstrapUrNetworkAndWasmAbiMode() {
        val validSig = "ab".repeat(64)
        val validKey = "cd".repeat(32)
        val otherKey = "ef".repeat(32)
        assertFalse(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("", validSig, listOf(validKey)) { _, _, _ -> true },
        )
        assertFalse(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("ok", "zz".repeat(64), listOf(validKey)) { _, _, _ -> true },
        )
        assertFalse(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("ok", "ab".repeat(32), listOf(validKey)) { _, _, _ -> true },
        )
        assertFalse(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("ok", validSig, listOf("short")) { _, _, _ -> true },
        )
        assertTrue(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("ok", validSig, listOf(otherKey, validKey)) { _, _, pk ->
                pk == validKey
            },
        )
        assertFalse(
            org.bootfi.android.data.SignedBootstrapVerifier.verify("ok", validSig, listOf(otherKey)) { _, _, pk ->
                pk == validKey
            },
        )

        assertEquals(
            org.bootfi.android.data.UrNetworkBridge.Availability.DisabledByConsent,
            org.bootfi.android.data.UrNetworkBridge.probeAvailability(consentEnabled = false),
        )
        assertEquals(
            org.bootfi.android.data.UrNetworkBridge.Availability.NotBundled,
            org.bootfi.android.data.UrNetworkBridge.probeAvailability(consentEnabled = true),
        )

        val defaultWasm = NodeKind.WasmTransport(
            upstreamUrl = "wss://water.example.com/ws",
            moduleBase64 = "AGFzbQEAAAA=",
            signatureHex = "aa".repeat(64),
            trustedSignerPubkeysHex = listOf("bb".repeat(32)),
        )
        val defaultJson = BootfiJson.encodeToString(NodeKind.serializer(), defaultWasm)
        assertFalse(defaultJson.contains("abi_mode"))

        val waterV1 = defaultWasm.copy(abiMode = NodeKind.WasmAbiMode.WATER_V1)
        val waterJson = BootfiJson.encodeToString(NodeKind.serializer(), waterV1)
        assertTrue(waterJson.contains("\"abi_mode\":\"water_v1\""))
        assertEquals(waterV1, BootfiJson.decodeFromString(NodeKind.serializer(), waterJson))
    }

    @Test
    fun wave6_bugHunt_androidHardeningRegressions() {
        // BUG-032: isolateImportedSecretRefs must rewrite s3SecretKeyRef and vlessUuidRef.
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "xd1",
                    name = "XD",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.XdriveRelay(
                        putUrlTemplate = "https://s3.example.com/up/{slot}",
                        getUrlTemplate = "https://s3.example.com/dn/{slot}",
                        authTokenRef = "local_tok",
                        s3SecretKeyRef = "local_s3",
                    ),
                ),
                NodeConfig(
                    id = "pp1",
                    name = "PP",
                    enabled = false,
                    priority = 20,
                    kind = NodeKind.ProxyPool(
                        sourceUrl = "https://pool.example.com/list",
                        authTokenRef = "local_ptok",
                        vlessUuidRef = "local_uuid",
                    ),
                ),
            ),
        )
        val isolated = org.bootfi.android.data.ProfileSchemaCodec.isolateImportedSecretRefs(prof)
        val xdAfter = isolated.profile.nodes[0].kind as NodeKind.XdriveRelay
        val ppAfter = isolated.profile.nodes[1].kind as NodeKind.ProxyPool
        assertTrue(org.bootfi.android.data.ProfileSchemaCodec.isUnboundImportRef(xdAfter.s3SecretKeyRef))
        assertTrue(org.bootfi.android.data.ProfileSchemaCodec.isUnboundImportRef(ppAfter.vlessUuidRef))

        // BUG-063: collectEnabledSecretRefs skips disabled node refs while collectSecretRefs keeps them.
        assertEquals(setOf("local_tok", "local_s3"), ProfileSanitizer.collectEnabledSecretRefs(prof))
        assertEquals(setOf("local_tok", "local_s3", "local_ptok", "local_uuid"), ProfileSanitizer.collectSecretRefs(prof))

        // BUG-053 / BUG-071: AmneziaWgConfig.validate rejects s1+84==s3, s2+28==s3, and oversized CPS.
        val badS3 = NodeKind.AmneziaWgConfig(s1 = 10, s2 = 20, s3 = 94)
        assertTrue(badS3.validate()?.contains("S3") == true)
        val badS3b = NodeKind.AmneziaWgConfig(s1 = 10, s2 = 20, s3 = 48)
        assertTrue(badS3b.validate()?.contains("S3") == true)
        val badCps = NodeKind.AmneziaWgConfig(i1 = "<r 1000><r 1000>")
        assertTrue(badCps.validate()?.contains("1400") == true)

        // BUG-067: ConfigParsers full userinfo, insecure=1 consent gate, explicit turn ?peer=, IPv6 strip.
        val hy2 = ConfigParsers.parseProxyUri("hy2://u:p:w@edge.example.com:443?insecure=1#H").getOrThrow()
        val hy2k = hy2.node.kind as NodeKind.Hysteria2
        assertEquals("u:p:w", hy2.secrets[hy2k.passwordRef])
        assertFalse(hy2k.insecure)
        assertTrue(ConfigParsers.requiresInsecureTlsConsent(hy2))
        val hy2Approved = ConfigParsers.withInsecureTlsApproved(hy2)
        assertTrue((hy2Approved.node.kind as NodeKind.Hysteria2).insecure)
        val at = ConfigParsers.parseProxyUri("anytls://user:sec@edge.example.com:443#A").getOrThrow()
        val atk = at.node.kind as NodeKind.AnyTls
        assertEquals("user:sec", at.secrets[atk.passwordRef])
        assertTrue(ConfigParsers.parseProxyUri("turn://u:p@turn.example.com:3478").isFailure)
        val v6 = ConfigParsers.parseProxyUri("socks5://[2001:db8::1]:1080").getOrThrow()
        assertEquals("2001:db8::1", (v6.node.kind as NodeKind.Socks5).host)

        // BUG-069: PolicyStrictnessGuard flags Hysteria2.insecure and allowInsecurePlaintextAuth relaxations.
        val base = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "h1",
                    name = "H",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.Hysteria2(host = "h.example.com", port = 443, passwordRef = "pw", insecure = false),
                ),
            ),
        )
        val relaxed = base.copy(
            nodes = listOf(
                base.nodes[0].copy(
                    kind = (base.nodes[0].kind as NodeKind.Hysteria2).copy(insecure = true),
                ),
            ),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(relaxed, base))
    }
}
