package org.bootfi.android

import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.DryRunDestination
import org.bootfi.android.data.DryRunProtocol
import org.bootfi.android.data.DryRunVerdictTone
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.PolicyDryRunEvaluator
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.SemVer
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.StrategyControlMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootfiParsersAndSecurityTests {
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

    @Test
    fun bug044_signedBootstrapV2AndStrictUtf8Decode() {
        val domain = org.bootfi.android.data.SignedBootstrapVerifier.UNIFIED_PUSH_DOMAIN
        val sig = "a".repeat(128)
        val pk = "b".repeat(64)
        assertNull(
            org.bootfi.android.data.SignedBootstrapVerifier.verifyV2(
                domain = "",
                payloadUtf8 = """{"seq":2,"expires_at_ms":9999999999999}""",
                signatureHex = sig,
                pinnedPubkeysHex = listOf(pk),
                nowMs = 1000L,
                lastSeq = 1L,
                nativeVerifierV2 = { _, _, _, _, _, _ -> 2L },
            ),
        )
        assertNull(
            org.bootfi.android.data.SignedBootstrapVerifier.verifyV2(
                domain = "bad\u0000domain",
                payloadUtf8 = """{"seq":2,"expires_at_ms":9999999999999}""",
                signatureHex = sig,
                pinnedPubkeysHex = listOf(pk),
                nowMs = 1000L,
                lastSeq = 1L,
                nativeVerifierV2 = { _, _, _, _, _, _ -> 2L },
            ),
        )
        assertNull(
            org.bootfi.android.data.SignedBootstrapVerifier.verifyV2(
                domain = domain,
                payloadUtf8 = """{"seq":1,"expires_at_ms":9999999999999}""",
                signatureHex = sig,
                pinnedPubkeysHex = listOf(pk),
                nowMs = 1000L,
                lastSeq = 1L,
                nativeVerifierV2 = { _, _, _, _, _, _ -> 1L },
            ),
        )
        assertEquals(
            2L,
            org.bootfi.android.data.SignedBootstrapVerifier.verifyV2(
                domain = domain,
                payloadUtf8 = """{"seq":2,"expires_at_ms":9999999999999}""",
                signatureHex = sig,
                pinnedPubkeysHex = listOf(pk),
                nowMs = 1000L,
                lastSeq = 1L,
                nativeVerifierV2 = { _, _, _, _, _, _ -> 2L },
            ),
        )
        assertNull(org.bootfi.android.service.UnifiedPushReceiver.decodeUtf8Strict(byteArrayOf(0xC3.toByte(), 0x28)))
        assertEquals("ok", org.bootfi.android.service.UnifiedPushReceiver.decodeUtf8Strict("ok".toByteArray(Charsets.UTF_8)))
    }

    @Test
    fun bug046_policyStrictnessGuardDetectsAllFiveWeakenings() {
        val s5Base = ProfileConfig(
            nodes = listOf(NodeConfig("s1", "S", true, 10, NodeKind.Socks5("p.example", 1080, remoteDns = true))),
        )
        val s5Weak = s5Base.copy(
            nodes = listOf(s5Base.nodes[0].copy(kind = (s5Base.nodes[0].kind as NodeKind.Socks5).copy(remoteDns = false))),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(s5Weak, s5Base))

        val vlessBase = ProfileConfig(
            nodes = listOf(
                NodeConfig("v1", "V", true, 10, NodeKind.Vless("v.example", 443, uuidRef = "u", tls = true, realityPublicKeyB64 = "pk1")),
            ),
        )
        val vlessNoTls = vlessBase.copy(
            nodes = listOf(vlessBase.nodes[0].copy(kind = (vlessBase.nodes[0].kind as NodeKind.Vless).copy(tls = false))),
        )
        val vlessNoReality = vlessBase.copy(
            nodes = listOf(vlessBase.nodes[0].copy(kind = (vlessBase.nodes[0].kind as NodeKind.Vless).copy(realityPublicKeyB64 = null))),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(vlessNoTls, vlessBase))
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(vlessNoReality, vlessBase))

        val hyBase = ProfileConfig(
            nodes = listOf(
                NodeConfig("h1", "H", true, 10, NodeKind.Hysteria2("h.example", 443, passwordRef = "p", pinSha256Hex = "a".repeat(64))),
            ),
        )
        val hyNoPin = hyBase.copy(
            nodes = listOf(hyBase.nodes[0].copy(kind = (hyBase.nodes[0].kind as NodeKind.Hysteria2).copy(pinSha256Hex = null))),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(hyNoPin, hyBase))

        val dohBase = ProfileConfig(
            dns = DnsConfig.DoH(
                url = "https://dns.example/dns-query",
                backupDoh = listOf(org.bootfi.android.model.DnsBackupEndpoint(url = "https://b1.example/dns-query")),
            ),
        )
        val dohWeak = dohBase.copy(
            dns = DnsConfig.DoH(url = "https://dns.example/dns-query", backupDoh = emptyList()),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(dohWeak, dohBase))

        val domBase = ProfileConfig(
            domainProfiles = listOf(
                org.bootfi.android.model.DomainProfileConfig(
                    id = "dp1",
                    name = "DP",
                    enabled = true,
                    rules = listOf(
                        org.bootfi.android.model.DomainServiceRule(
                            id = "r1",
                            label = "R1",
                            domains = listOf("example.com"),
                            action = org.bootfi.android.model.DomainRouteAction.Node("v1"),
                        ),
                    ),
                ),
            ),
        )
        val domWeak = domBase.copy(
            domainProfiles = listOf(
                domBase.domainProfiles[0].copy(
                    rules = listOf(domBase.domainProfiles[0].rules[0].copy(action = org.bootfi.android.model.DomainRouteAction.Direct)),
                ),
            ),
        )
        assertTrue(org.bootfi.android.data.PolicyStrictnessGuard.hasAnyRelaxation(domWeak, domBase))
    }

    @Test
    fun bug049_wssQueryParamsJsonDepthAndConsentRevision() {
        val parsed = ConfigParsers.parseProxyUri("wss://relay.example.com/apiws?proxyip=1.2.3.4&foo=bar").getOrThrow()
        val wss = parsed.node.kind as NodeKind.WssRelay
        assertTrue(wss.url.contains("proxyip=1.2.3.4"))
        assertTrue(wss.url.contains("foo=bar"))

        val deep = "[".repeat(80) + "]".repeat(80)
        assertTrue(org.bootfi.android.data.BoundedDocumentIo.validateJsonObjectBounded(deep, maxBytes = 1024).isFailure)

        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, ownPackageName = "org.bootfi.android")
        val c0 = repo.getPrivacyConsents()
        val c1 = repo.updatePrivacyConsents { it.copy(allowSmartDnsRelay = !c0.allowSmartDnsRelay) }
        assertEquals(c0.consentRevision + 1L, c1.consentRevision)
        val c2 = repo.updatePrivacyConsents { it.copy(telemetryManifestUrl = "https://cfg.example.org/manifest.json") }
        assertEquals(c1.consentRevision + 1L, c2.consentRevision)
    }

    @Test
    fun bug070_policyDryRunChecksProtectedTunnelKindForMandatoryNodeAndPlugin() {
        val plainSocks = NodeConfig("s1", "Plain", true, 10, NodeKind.Socks5("p.example", 1080))
        val pluginEnc = NodeConfig("p1", "Plug", true, 20, NodeKind.Plugin("org.bootfi.test", isEncryptedTunnel = true))
        val profile = ProfileConfig(
            nodes = listOf(plainSocks, pluginEnc),
            appRules = mapOf(
                "com.example.a" to AppRule(kind = AppRuleKind.MANDATORY_NODE, allowedNodes = listOf("s1")),
                "com.example.b" to AppRule(kind = AppRuleKind.MANDATORY_TUNNEL),
            ),
        )
        val resPlain = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.example.a",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertTrue(resPlain.tone != org.bootfi.android.data.DryRunVerdictTone.PROTECTED)

        val resPlug = PolicyDryRunEvaluator.evaluate(
            profile = profile.copy(nodes = listOf(pluginEnc)),
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.example.b",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals(org.bootfi.android.data.DryRunVerdictTone.PROTECTED, resPlug.tone)
    }

    @Test
    fun bug071_semVerPreReleaseAndDomainProfileDefaultsPreserveTelegramWsOff() {
        val beta2 = SemVer.parse("1.6.2-beta.2")!!
        val beta10 = SemVer.parse("1.6.2-beta.10")!!
        assertTrue(beta10 > beta2)

        val baseWithCompat = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "local_compat",
                    name = "Local",
                    enabled = true,
                    priority = 90,
                    kind = NodeKind.LocalCompat(telegramWsBridge = false),
                ),
            ),
        )
        val afterReseed = DomainProfileDefaults.seedDefaultsIfEmpty(baseWithCompat)
        val compat = afterReseed.nodes.first { it.kind is NodeKind.LocalCompat }.kind as NodeKind.LocalCompat
        assertFalse(compat.telegramWsBridge)
    }

    @Test
    fun bug076_bug079_bug081_historyStoreDiagAllowlistAndIpv6Literal() {
        val storage = InMemoryProfileStorage()
        val store = org.bootfi.android.data.QualityHistoryStore(storage)
        store.record(
            category = org.bootfi.android.model.QualityEventCategory.LIFECYCLE,
            outcome = "started",
            reasonCode = "ok",
            retention = org.bootfi.android.model.HistoryRetentionPolicy.DAYS_7,
            nowMs = 1_000L,
        )
        assertEquals(1, store.list(org.bootfi.android.model.HistoryRetentionPolicy.DAYS_7, nowMs = 2_000L).size)
        storage.putString(org.bootfi.android.data.QualityHistoryStore.KEY_QUALITY_HISTORY_V1, "")
        assertTrue(store.list(org.bootfi.android.model.HistoryRetentionPolicy.DAYS_7, nowMs = 3_000L).isEmpty())

        val built = org.bootfi.android.data.DiagnosticReportBuilder.build(
            requestId = 1L,
            level = org.bootfi.android.model.DiagnosticReportLevel.MINIMAL,
            appVersion = "1.6.2",
            serviceSnapshot = org.bootfi.android.service.ServiceSnapshot(),
            rawNativeJson = null,
            profile = null,
            strategyControlMode = StrategyControlMode.AUTONOMOUS,
            applyPhase = "idle",
            desiredRevision = 1L,
            appliedRevision = 1L,
            confirmedRevision = 1L,
            contextFingerprint = "fp",
            generatedAtMs = 5_000L,
            errorCodes = listOf("timeout", "secret_user_hostname"),
        ).getOrThrow()
        assertTrue(built.contentJson.contains("\"timeout\""))
        assertFalse(built.contentJson.contains("secret_user_hostname"))

        assertTrue(org.bootfi.android.model.ServiceAvailabilityCalculator.isRawIpLiteral("2001:db8::1"))
        assertTrue(org.bootfi.android.model.ServiceAvailabilityCalculator.isRawIpLiteral("[2001:db8::1]"))
        assertFalse(org.bootfi.android.model.ServiceAvailabilityCalculator.isRawIpLiteral("kws2.web.telegram.org"))
    }
}
