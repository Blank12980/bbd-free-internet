package org.bootfi.android

import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiStrictJson
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.DryRunDestination
import org.bootfi.android.data.DryRunProtocol
import org.bootfi.android.data.DryRunVerdictTone
import org.bootfi.android.data.PolicyDryRunEvaluator
import org.bootfi.android.data.PolicyStrictnessGuard
import org.bootfi.android.data.RoutePreviewBridge
import org.bootfi.android.data.RoutePreviewEvaluator
import org.bootfi.android.data.TunSignatureHash
import org.bootfi.android.data.requiresInTunLanEnforcement
import org.bootfi.android.model.AppRule
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DnsFallbackMode
import org.bootfi.android.model.DomainProfileConfig
import org.bootfi.android.model.DomainRouteAction
import org.bootfi.android.model.DomainServiceRule
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkStateDto
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PreviewDestinationKindDto
import org.bootfi.android.model.PreviewOwnerKindDto
import org.bootfi.android.model.PreviewRouteRequestDto
import org.bootfi.android.model.PreviewRouteResponseDto
import org.bootfi.android.model.PreviewScopeStatusDto
import org.bootfi.android.model.PreviewSourceDto
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.RoutePreviewState
import org.bootfi.android.model.RulePrecedenceMode
import org.bootfi.android.model.TcpDesyncMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutePreviewAndPolicyTests {
    @Test
    fun t05_d4_tunSignatureUpdatesWhenBlockedRuleRequiresInTunLanEnforcement() {
        val basePermissive = ProfileConfig(
            killSwitch = KillSwitchMode.AUTO_DIRECT_ALLOWED,
            lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
            nodes = listOf(NodeConfig.directDefault()),
        )
        assertFalse(basePermissive.requiresInTunLanEnforcement())
        val sigPermissive = TunSignatureHash.buildCanonicalSignature(basePermissive, apiLevel = 35)
        assertTrue(sigPermissive.excludedLanCidrs.isNotEmpty())

        // SELECTIVE and profiles without enabled Direct/LocalCompat MUST enforce LAN in TUN (BUG-065).
        assertTrue(basePermissive.copy(killSwitch = KillSwitchMode.SELECTIVE).requiresInTunLanEnforcement())
        assertTrue(basePermissive.copy(nodes = emptyList()).requiresInTunLanEnforcement())

        // Adding a single BLOCKED app rule under AllowPrivateSubnets MUST remove global LAN excludeRoute!
        val withBlocked = basePermissive.copy(
            appRules = mapOf("com.blocked" to AppRule(kind = AppRuleKind.BLOCKED, allowDirect = false)),
        )
        assertTrue(withBlocked.requiresInTunLanEnforcement())
        val sigBlocked = TunSignatureHash.buildCanonicalSignature(withBlocked, apiLevel = 35)
        assertTrue(sigBlocked.excludedLanCidrs.isEmpty())
        assertNotEquals(sigPermissive, sigBlocked)
    }

    @Test
    fun t05_d4_evaluatorParityMatchesRustRules() {
        val wgNode = NodeConfig(
            id = "wg1",
            name = "WG",
            enabled = true,
            priority = 10,
            kind = NodeKind.WireGuard(
                endpointHost = "1.2.3.4",
                endpointPort = 51820,
                peerPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                privateKeyRef = "wg_priv",
            ),
        )
        val profile = ProfileConfig(
            killSwitch = KillSwitchMode.SELECTIVE,
            lanPolicy = LanPolicy.ALLOW_PRIVATE_SUBNETS,
            nodes = listOf(wgNode, NodeConfig.directDefault()),
            appRules = mapOf(
                "com.blocked" to AppRule(kind = AppRuleKind.BLOCKED, allowDirect = false),
            ),
        )

        // Selective + Unknown + UDP + Public -> MUST block (UnknownOwnerFailClosed).
        val unknownRes = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = null,
            protocol = DryRunProtocol.UDP,
            destination = DryRunDestination.PUBLIC,
        )
        assertEquals(DryRunVerdictTone.BLOCKED, unknownRes.tone)
        assertEquals("UnknownOwnerFailClosed", unknownRes.code)

        // Explicit BLOCKED + AllowPrivateSubnets + LAN -> MUST block (AppRuleBlocked beats LAN).
        val blockedLan = PolicyDryRunEvaluator.evaluate(
            profile = profile,
            isVpnActive = true,
            isLockdownEnabled = false,
            baseNetworkLost = false,
            nodeStatuses = emptyMap(),
            packageName = "com.blocked",
            protocol = DryRunProtocol.TCP,
            destination = DryRunDestination.LAN,
        )
        assertEquals(DryRunVerdictTone.BLOCKED, blockedLan.tone)
        assertEquals("AppRuleBlocked", blockedLan.code)
    }

    @Test
    fun t05_d9_routePreviewClientNeverFakesAllowWhenJniUnavailableAndNormalizesNoneTransport() {
        val profile = ProfileConfig(revision = 4L)
        val nullBridge = RoutePreviewBridge { _, _ -> null }
        val resMissingJni = RoutePreviewEvaluator.preview(
            bridge = nullBridge,
            sessionId = null,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = profile,
            networkState = NetworkStateDto(transport = "none"),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "udp",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertTrue(resMissingJni is RoutePreviewState.Unavailable)
        assertEquals("jni_unavailable", (resMissingJni as RoutePreviewState.Unavailable).reasonCode)

        // Active session without session ID also yields Unavailable immediately.
        val resNoSession = RoutePreviewEvaluator.preview(
            bridge = nullBridge,
            sessionId = null,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.ACTIVE_SESSION,
            profile = profile,
            networkState = NetworkStateDto(),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "tcp",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertEquals("no_active_session", (resNoSession as RoutePreviewState.Unavailable).reasonCode)

        // Unsupported schema returned by Rust -> Unavailable.
        val badSchemaBridge = RoutePreviewBridge { _, _ ->
            BootfiJson.encodeToString(
                PreviewRouteResponseDto(
                    previewSchemaVersion = 99,
                    ok = false,
                    reasonCode = "unsupported_preview_schema",
                ),
            )
        }
        val resBadSchema = RoutePreviewEvaluator.preview(
            bridge = badSchemaBridge,
            sessionId = 1L,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = profile,
            networkState = NetworkStateDto(),
            owner = PreviewOwnerKindDto.KnownApp("com.example", installed = true),
            protocol = "tcp",
            destination = PreviewDestinationKindDto.LAN_V4,
        )
        assertTrue(resBadSchema is RoutePreviewState.Unavailable)

        // Valid bridge call receives normalized transport ("other") and returns Ready cleanly.
        var capturedRequest: PreviewRouteRequestDto? = null
        val okBridge = RoutePreviewBridge { _, reqJson ->
            capturedRequest = BootfiJson.decodeFromString<PreviewRouteRequestDto>(reqJson)
            BootfiJson.encodeToString(
                PreviewRouteResponseDto(
                    previewSchemaVersion = 1,
                    ok = true,
                    scopeStatus = PreviewScopeStatusDto.CAPTURED_BY_VPN,
                    policyDecision = "block",
                    reasonCode = "unknown_owner_fail_closed",
                    evidence = "policy_only_not_observed",
                    profileRevision = 4L,
                ),
            )
        }
        val okState = RoutePreviewEvaluator.preview(
            bridge = okBridge,
            sessionId = null,
            ownPackageName = "org.bootfi.android",
            source = PreviewSourceDto.DRAFT_PROFILE,
            profile = profile,
            networkState = NetworkStateDto(transport = "none", hasIpv4 = true, hasIpv6 = true),
            owner = PreviewOwnerKindDto.UnknownUid,
            protocol = "UDP",
            destination = PreviewDestinationKindDto.PUBLIC_V4,
        )
        assertTrue(okState is RoutePreviewState.Ready)
        assertEquals("other", capturedRequest?.network?.transport)
        assertEquals(false, capturedRequest?.network?.hasIpv4)
        assertEquals("udp", capturedRequest?.proto)
    }

    @Test
    fun t06_legacyDohJsonDefaultsToBalancedAndStrictnessGuardDetectsFallbackRelaxation() {
        val legacyProfileJson = """
            {
              "schema_version": 1,
              "profile_id": "legacy_dns",
              "name": "Legacy",
              "revision": 1,
              "kill_switch": "selective",
              "scope": { "mode": "all_apps" },
              "default_rule": { "kind": "auto", "quality": "default", "allow_direct": true, "allowed_nodes": [] },
              "app_rules": {},
              "nodes": [],
              "dns": {
                "mode": "doh",
                "url": "https://dns.quad9.net/dns-query",
                "bootstrap_ips": ["9.9.9.9"]
              },
              "lan_policy": "block",
              "captive_portal_policy": { "mode": "block_until_user_action" },
              "mtu": { "tun_mtu": 1420, "wireguard_mtu": 1280 },
              "auto_routing": true,
              "allow_ipv6": true
            }
        """.trimIndent()
        val decoded = BootfiStrictJson.decodeFromString<ProfileConfig>(legacyProfileJson)
        val doh = decoded.dns as DnsConfig.DoH
        assertEquals(DnsFallbackMode.BALANCED, doh.fallbackMode)
        assertFalse(doh.allowPlainUdpFallback)
        assertEquals(3, doh.backupDoh.size)

        val strictBaseline = ProfileConfig(
            dns = DnsConfig.DoH(
                url = "https://dns.quad9.net/dns-query",
                bootstrapIps = listOf("9.9.9.9"),
                fallbackMode = DnsFallbackMode.STRICT,
            ),
        )
        val relaxedBal = ProfileConfig(
            dns = DnsConfig.DoH(
                url = "https://dns.quad9.net/dns-query",
                bootstrapIps = listOf("9.9.9.9"),
                fallbackMode = DnsFallbackMode.BALANCED,
            ),
        )
        assertTrue(PolicyStrictnessGuard.findRelaxations(relaxedBal, strictBaseline).any { it.fieldKey == "dns" })
    }

    @Test
    fun t16_rulePrecedenceDefaultAndStrictJsonRoundTrip() {
        val defaultProfile = ProfileConfig()
        assertEquals(RulePrecedenceMode.APP_RULES_FIRST, defaultProfile.rulePrecedence)

        val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(defaultProfile).copy(
            rulePrecedence = RulePrecedenceMode.DOMAIN_PROFILES_FIRST,
            appRules = mapOf(
                "com.example.app" to AppRule(
                    kind = AppRuleKind.AUTO,
                    dnsOverride = DnsConfig.DoH(url = "https://dns.quad9.net/dns-query"),
                ),
            ),
            nodes = listOf(
                NodeConfig(
                    id = "wss_1",
                    name = "Cloud Run Relay",
                    kind = NodeKind.WssRelay(
                        url = "wss://relay.example.com/tunnel",
                        desyncMode = TcpDesyncMode.SPLIT,
                    ),
                ),
                NodeConfig.directDefault(),
            ),
        )
        val encoded = BootfiStrictJson.encodeToString(seeded)
        val decoded = BootfiStrictJson.decodeFromString<ProfileConfig>(encoded)
        assertEquals(RulePrecedenceMode.DOMAIN_PROFILES_FIRST, decoded.rulePrecedence)
        assertEquals(3, decoded.domainProfiles.size)
        assertEquals(0, decoded.smartDnsCatalog.size)
        assertEquals(
            "https://dns.quad9.net/dns-query",
            (decoded.appRules["com.example.app"]?.dnsOverride as? DnsConfig.DoH)?.url,
        )
        assertEquals(
            "wss://relay.example.com/tunnel",
            (decoded.nodes.first { it.id == "wss_1" }.kind as? NodeKind.WssRelay)?.url,
        )
    }

    @Test
    fun iter2_policyStrictnessGuardDetectsDeletedDisabledAndNarrowedBlocks() {
        val blockRule = DomainServiceRule(
            id = "blk_1",
            label = "Block Tracker",
            enabled = true,
            domains = listOf("a.example", "b.example"),
            action = DomainRouteAction.Block,
        )
        val blockProfile = DomainProfileConfig(
            id = "custom_block",
            name = "Blocks",
            enabled = true,
            rules = listOf(blockRule),
        )
        val baseline = ProfileConfig(domainProfiles = listOf(blockProfile))

        val deletedProfile = ProfileConfig(domainProfiles = emptyList())
        assertTrue(
            "Deleting profile with block rule must be flagged",
            PolicyStrictnessGuard.findRelaxations(deletedProfile, baseline).isNotEmpty(),
        )

        val disabledProfile = ProfileConfig(domainProfiles = listOf(blockProfile.copy(enabled = false)))
        assertTrue(
            "Disabling profile with block rule must be flagged",
            PolicyStrictnessGuard.findRelaxations(disabledProfile, baseline).isNotEmpty(),
        )

        val narrowedRule = ProfileConfig(
            domainProfiles = listOf(
                blockProfile.copy(rules = listOf(blockRule.copy(domains = listOf("a.example")))),
            ),
        )
        assertTrue(
            "Narrowing block rule domains must be flagged",
            PolicyStrictnessGuard.findRelaxations(narrowedRule, baseline).isNotEmpty(),
        )

        val disabledRule = ProfileConfig(
            domainProfiles = listOf(
                blockProfile.copy(rules = listOf(blockRule.copy(enabled = false))),
            ),
        )
        assertTrue(
            "Disabling block rule must be flagged",
            PolicyStrictnessGuard.findRelaxations(disabledRule, baseline).isNotEmpty(),
        )
    }

    @Test
    fun iter3_policyStrictnessGuardFlagsDeletedOrDisabledInsecureNodeOnRollback() {
        val insecureNode = NodeConfig(
            id = "plain_px",
            name = "Plain HTTP Proxy",
            enabled = true,
            kind = NodeKind.HttpProxy(
                host = "proxy.example.com",
                port = 8080,
                username = "u",
                passwordRef = "pw",
                allowInsecurePlaintextAuth = true,
            ),
        )
        val rollbackCandidate = ProfileConfig(nodes = listOf(insecureNode, NodeConfig.directDefault()))

        val deletedBaseline = ProfileConfig(nodes = listOf(NodeConfig.directDefault()))
        assertTrue(
            "Rollback re-introducing deleted insecure node must be flagged",
            PolicyStrictnessGuard.findRelaxations(rollbackCandidate, deletedBaseline)
                .any { it.fieldKey.contains("plain_px") },
        )

        val disabledBaseline = ProfileConfig(
            nodes = listOf(insecureNode.copy(enabled = false), NodeConfig.directDefault()),
        )
        assertTrue(
            "Rollback re-enabling disabled insecure node must be flagged",
            PolicyStrictnessGuard.findRelaxations(rollbackCandidate, disabledBaseline)
                .any { it.fieldKey.contains("plain_px") },
        )
    }
}
