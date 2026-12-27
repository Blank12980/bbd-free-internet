package org.bootfi.android

import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiStrictJson
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.PluginImportResult
import org.bootfi.android.data.PluginRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.ProfileSchemaCodec
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PluginAttachmentConfig
import org.bootfi.android.model.PluginBundleDto
import org.bootfi.android.model.PluginHookKind
import org.bootfi.android.model.PluginInspectionResultDto
import org.bootfi.android.model.PluginManifestDto
import org.bootfi.android.model.PluginTrustPolicyDto
import org.bootfi.android.model.PluginTrustStatusDto
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.util.Base64

class PluginSystemTests {
    private val sampleWasmB64: String =
        Base64.getEncoder().encodeToString(byteArrayOf(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00))

    private fun sampleBundle(
        id: String = "org.bootfi.test.plugin",
        sigHex: String? = null,
        signerHex: String? = null,
    ): PluginBundleDto = PluginBundleDto(
        manifest = PluginManifestDto(
            id = id,
            name = "Test Plugin",
            version = "1.0.0",
            hooks = listOf(PluginHookKind.TRANSPORT_TCP, PluginHookKind.POLICY_HOOK),
        ),
        wasmBase64 = sampleWasmB64,
        signatureHex = sigHex,
        signerPubkeyHex = signerHex,
    )

    @Test
    fun profileAndNodePluginStrictJsonRoundtripAndOmitWhenEmpty() {
        val emptyProfile = ProfileConfig()
        val emptyEncoded = BootfiStrictJson.encodeToString(emptyProfile)
        assertFalse(emptyEncoded.contains("\"plugins\""))

        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "plug_1",
                    name = "Custom Plugin Node",
                    enabled = true,
                    priority = 15,
                    kind = NodeKind.Plugin(
                        pluginId = "org.bootfi.test.plugin",
                        configJson = """{"mode":"fast"}""",
                        secretRefs = mapOf("token" to "sec_tok_1"),
                        supportsTcp = true,
                        supportsUdp = true,
                        isEncryptedTunnel = false,
                        allowIpv6 = true,
                        remoteDns = true,
                    ),
                ),
            ),
            plugins = listOf(
                PluginAttachmentConfig(
                    pluginId = "org.bootfi.test.plugin",
                    enabled = true,
                    priority = 10,
                    enabledHooks = listOf(PluginHookKind.POLICY_HOOK),
                    configJson = """{"blocked_domains":["ads.example"]}""",
                    secretRefs = mapOf("api_key" to "sec_api_1"),
                    targetDomains = listOf("example.com"),
                    targetNodeIds = listOf("plug_1"),
                ),
            ),
        )
        val encoded = BootfiStrictJson.encodeToString(profile)
        val decoded = BootfiStrictJson.decodeFromString<ProfileConfig>(encoded)
        assertEquals(profile, decoded)
    }

    @Test
    fun consentMaskAndSecretIsolationCoverNodesAndAttachments() {
        val profile = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "plug_node",
                    name = "Plug",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.Plugin(
                        pluginId = "org.bootfi.test.plugin",
                        secretRefs = mapOf("token" to "orig_node_tok"),
                    ),
                ),
            ),
            plugins = listOf(
                PluginAttachmentConfig(
                    pluginId = "org.bootfi.test.plugin",
                    enabled = true,
                    secretRefs = mapOf("api_key" to "orig_att_key"),
                ),
            ),
        )

        val disabled = ProfileSanitizer.applyConsentMask(profile, PrivacyConsentState(allowRustPlugins = false))
        assertFalse(disabled.nodes.first().enabled)
        assertTrue(disabled.plugins.isEmpty())

        val enabled = ProfileSanitizer.applyConsentMask(profile, PrivacyConsentState(allowRustPlugins = true))
        assertTrue(enabled.nodes.first().enabled)
        assertEquals(1, enabled.plugins.size)

        val refs = ProfileSanitizer.collectSecretRefs(profile)
        assertEquals(setOf("orig_node_tok", "orig_att_key"), refs)

        val isolated = ProfileSchemaCodec.isolateImportedSecretRefs(profile)
        val nodeTok = (isolated.profile.nodes.first().kind as NodeKind.Plugin).secretRefs["token"]
        val attKey = isolated.profile.plugins.first().secretRefs["api_key"]
        assertTrue(ProfileSchemaCodec.isUnboundImportRef(nodeTok))
        assertTrue(ProfileSchemaCodec.isUnboundImportRef(attKey))
        assertTrue("plug_node" in isolated.nodesRequiringKeys)
        assertTrue("plugin:org.bootfi.test.plugin" in isolated.nodesRequiringKeys)
    }

    @Test
    fun repositoryRejectsPathTraversalOversizeAndGatesRuntimeSpec() {
        val dir = Files.createTempDirectory("bootfi_plug_test").toFile()
        try {
            val storage = InMemoryProfileStorage()
            val repo = PluginRepository(dir, storage)

            assertFalse(PluginRepository.validatePluginId("../evil"))
            assertFalse(PluginRepository.validatePluginId("a/b"))
            assertNull(repo.safePluginFile("../evil"))

            val badBundle = BootfiJson.encodeToString(sampleBundle(id = "../evil"))
            val badRes = repo.importBundle(badBundle, PrivacyConsentState(allowRustPlugins = true))
            assertTrue(badRes is PluginImportResult.Rejected)
            assertEquals("invalid_id", (badRes as PluginImportResult.Rejected).code)

            val huge = " ".repeat(PluginRepository.MAX_BUNDLE_BYTES + 1)
            val hugeRes = repo.importBundle(huge, PrivacyConsentState(allowRustPlugins = true))
            assertTrue(hugeRes is PluginImportResult.Rejected)
            assertEquals("bundle_size", (hugeRes as PluginImportResult.Rejected).code)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun repositoryUsesAuthoritativeInspectorHashForUnsignedDevPinningAndClearsPins() {
        val dir = Files.createTempDirectory("bootfi_plug_dev").toFile()
        try {
            val storage = InMemoryProfileStorage()
            val authoritativeDigest = "a".repeat(64)
            var callCount = 0
            val repo = PluginRepository(
                pluginsDir = dir,
                storage = storage,
                inspector = { _, trustJson ->
                    callCount += 1
                    val trust = BootfiJson.decodeFromString<PluginTrustPolicyDto>(trustJson)
                    val pinned = trust.allowUnsignedDev &&
                        trust.pinnedDevSha256Hex.any { it.equals(authoritativeDigest, ignoreCase = true) }
                    BootfiJson.encodeToString(
                        PluginInspectionResultDto(
                            ok = pinned,
                            pluginId = "org.bootfi.test.plugin",
                            name = "Test Plugin",
                            version = "1.0.0",
                            bundleSha256Hex = authoritativeDigest,
                            trustStatus = if (pinned) {
                                PluginTrustStatusDto.UnsignedDevPinned(authoritativeDigest)
                            } else {
                                PluginTrustStatusDto.Untrusted("pin required")
                            },
                            manifest = sampleBundle().manifest,
                            error = if (pinned) null else "pin required",
                        ),
                    )
                },
            )

            val raw = BootfiJson.encodeToString(sampleBundle())
            val denied = repo.importBundle(raw, PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = false))
            assertTrue(denied is PluginImportResult.Rejected)

            callCount = 0
            val ok = repo.importBundle(raw, PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = true))
            assertTrue(ok is PluginImportResult.Ok)
            assertEquals(2, callCount)
            assertEquals(listOf(authoritativeDigest), repo.listPinnedDevHashes())

            val specOff = repo.buildRuntimeSpec(PrivacyConsentState(allowRustPlugins = false, allowUnsignedLocalPlugins = true))
            assertFalse(specOff.enabled)
            assertTrue(specOff.bundles.isEmpty())

            val specSignedOnly = repo.buildRuntimeSpec(PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = false))
            assertFalse(specSignedOnly.enabled)
            assertTrue(specSignedOnly.bundles.isEmpty())

            val specDev = repo.buildRuntimeSpec(PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = true))
            assertTrue(specDev.enabled)
            assertEquals(1, specDev.bundles.size)

            repo.clearPinnedDevHashes()
            assertTrue(repo.listPinnedDevHashes().isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun repositoryAcceptsSignedBundleWithTrustedSigner() {
        val dir = Files.createTempDirectory("bootfi_plug_signed").toFile()
        try {
            val storage = InMemoryProfileStorage()
            val signerPk = "b".repeat(64)
            assertTrue(repoAddSignerCheck(dir, storage, signerPk))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun repoAddSignerCheck(dir: java.io.File, storage: InMemoryProfileStorage, signerPk: String): Boolean {
        val sample = sampleBundle(sigHex = "c".repeat(128), signerHex = signerPk)
        val bundleHash = "d".repeat(64)
        val repo = PluginRepository(
            dir,
            storage,
            inspector = { _, _ ->
                BootfiJson.encodeToString(
                    PluginInspectionResultDto(
                        ok = true,
                        pluginId = sample.manifest.id,
                        name = sample.manifest.name,
                        version = sample.manifest.version,
                        abiVersion = 1,
                        wasmSizeBytes = 8,
                        wasmSha256Hex = "e".repeat(64),
                        bundleSha256Hex = bundleHash,
                        trustStatus = PluginTrustStatusDto.VerifiedSigned(signerPubkeyHex = signerPk),
                        manifest = sample.manifest,
                    ),
                )
            },
        )
        if (repo.addTrustedSigner("not-hex")) return false
        if (!repo.addTrustedSigner(signerPk)) return false
        val raw = BootfiJson.encodeToString(sample)
        val res = repo.importBundle(raw, PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = false))
        if (res !is PluginImportResult.Ok) return false
        val spec = repo.buildRuntimeSpec(PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = false))
        return spec.enabled && spec.bundles.size == 1 && res.record.isSigned
    }

    @Test
    fun bug020_trustStatusDiscriminatorDecodesRustTaggedJson() {
        val verified = BootfiJson.decodeFromString<PluginInspectionResultDto>(
            """{"ok":true,"trust_status":{"status":"verified_signed","signer_pubkey_hex":"${"a".repeat(64)}"}}""",
        )
        assertTrue(verified.trustStatus is PluginTrustStatusDto.VerifiedSigned)

        val devPinned = BootfiJson.decodeFromString<PluginInspectionResultDto>(
            """{"ok":true,"trust_status":{"status":"unsigned_dev_pinned","bundle_sha256_hex":"${"b".repeat(64)}"}}""",
        )
        assertTrue(devPinned.trustStatus is PluginTrustStatusDto.UnsignedDevPinned)

        val untrusted = BootfiJson.decodeFromString<PluginInspectionResultDto>(
            """{"ok":false,"trust_status":{"status":"untrusted","reason":"bad_sig"}}""",
        )
        assertTrue(untrusted.trustStatus is PluginTrustStatusDto.Untrusted)
    }

    @Test
    fun bug021_jvmFallbackFailsClosedOnForgedSignature() {
        val dir = Files.createTempDirectory("bootfi_plug_forged").toFile()
        try {
            val storage = InMemoryProfileStorage()
            val signerPk = "b".repeat(64)
            val repo = PluginRepository(dir, storage)
            assertTrue(repo.addTrustedSigner(signerPk))
            val raw = BootfiJson.encodeToString(sampleBundle(sigHex = "c".repeat(128), signerHex = signerPk))
            val res = repo.importBundle(raw, PrivacyConsentState(allowRustPlugins = true, allowUnsignedLocalPlugins = false))
            assertTrue(res is PluginImportResult.Rejected)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun bug007_profileImportResetsPluginIsEncryptedTunnel() {
        val prof = ProfileConfig(
            nodes = listOf(
                NodeConfig(
                    id = "plug_enc",
                    name = "Plugin",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.Plugin(
                        pluginId = "org.bootfi.test.plugin",
                        isEncryptedTunnel = true,
                    ),
                ),
            ),
        )
        val isolated = ProfileSchemaCodec.isolateImportedSecretRefs(prof)
        val importedKind = isolated.profile.nodes.single().kind as NodeKind.Plugin
        assertFalse(importedKind.isEncryptedTunnel)
    }
}
