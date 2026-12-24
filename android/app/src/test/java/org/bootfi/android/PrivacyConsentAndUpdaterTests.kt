package org.bootfi.android

import org.bootfi.android.data.ApkArchiveIdentity
import org.bootfi.android.data.ApkSignatureComparator
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.CachedApkMetadata
import org.bootfi.android.data.CachedApkStore
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.data.GitHubAssetDto
import org.bootfi.android.data.GitHubUpdater
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.LearnedNetworkStrategy
import org.bootfi.android.data.OutboundEndpointCategory
import org.bootfi.android.data.OutboundEndpointRegistry
import org.bootfi.android.data.ProfileCommandExecutor
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.ReleaseNotesFormatter
import org.bootfi.android.data.SecretSlot
import org.bootfi.android.data.SecretStore
import org.bootfi.android.data.Sha256ChecksumsParser
import org.bootfi.android.data.UpdateCancelledException
import org.bootfi.android.data.UpdateSecurityException
import org.bootfi.android.data.UpdaterStreamReader
import org.bootfi.android.data.UpdaterUrlPolicy
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.ValidationReportDto
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.ui.UpdateNotificationPolicy
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URL
import java.security.MessageDigest

class PrivacyConsentAndUpdaterTests {
    @Test
    fun t07_cleanDefaultsKeepAutoUpdatesOnAndBackgroundProbesRelayMemoryOff() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, "org.bootfi.android")

        val consents = repo.getPrivacyConsents()
        assertTrue(consents.autoCheckUpdates)
        assertFalse(consents.backgroundAutoTuneProbes)
        assertFalse(consents.allowExternalCfProxyRelay)
        assertFalse(consents.rememberNetworkStrategies)
        assertEquals(HistoryRetentionPolicy.SESSION_ONLY, consents.historyRetention)
        assertEquals(1L, consents.consentRevision)
        assertNull(consents.lastAutoUpdateCheckMs)
        assertNull(consents.lastCfDirectoryFetchMs)
        assertNull(consents.lastActiveProbeMs)
    }

    @Test
    fun t07_legacyAutoCheckUpdatesOptOutMigratesAndSyncs() {
        val storage = InMemoryProfileStorage()
        storage.putBoolean(ProfileRepository.KEY_AUTO_CHECK_UPDATES, false)
        val repo = ProfileRepository(storage, "org.bootfi.android")

        val migrated = repo.getPrivacyConsents()
        assertFalse(migrated.autoCheckUpdates)
        assertFalse(migrated.backgroundAutoTuneProbes)

        repo.updatePrivacyConsents { it.copy(autoCheckUpdates = true) }
        assertTrue(storage.getBoolean(ProfileRepository.KEY_AUTO_CHECK_UPDATES, false))
    }

    @Test
    fun t07_exportOmitsConsentsAndImportWithCfProxyDoesNotGrantConsent() {
        val storage = InMemoryProfileStorage()
        val secretStore = SecretStore(InMemorySecretBackend())
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val ready = repo.initialize(secretStore) as ProfileLoadResult.Ready

        val exported = repo.exportProfileJson(ready.activeProfile)
        assertFalse(exported.contains("privacy_consents"))
        assertFalse(exported.contains("autoCheckUpdates"))
        assertFalse(exported.contains("backgroundAutoTuneProbes"))
        assertFalse(exported.contains("allowExternalCfProxyRelay"))
        assertFalse(exported.contains("rememberNetworkStrategies"))
        assertFalse(exported.contains("historyRetention"))

        val withCfRelay = BootfiDefaultPresets.defaultServicesProfile().copy(
            nodes = listOf(
                NodeConfig(
                    id = "compat_cf",
                    name = "CF Compat",
                    enabled = true,
                    priority = 10,
                    kind = NodeKind.LocalCompat(
                        telegramWsBridge = true,
                        telegramCfProxyEnabled = true,
                        telegramCfProxyDomains = listOf("example.workers.dev"),
                    ),
                ),
            ),
        )
        val importedJson = repo.exportProfileJson(withCfRelay)
        val decoded = repo.parseImportedProfile(importedJson).getOrThrow()

        // Importing a profile with telegramCfProxyEnabled=true leaves local consent OFF and masks runtime execution.
        assertFalse(repo.getPrivacyConsents().allowExternalCfProxyRelay)
        assertTrue((decoded.nodes.first().kind as NodeKind.LocalCompat).telegramCfProxyEnabled)

        val masked = ProfileSanitizer.applyConsentMask(decoded, repo.getPrivacyConsents())
        assertFalse((masked.nodes.first().kind as NodeKind.LocalCompat).telegramCfProxyEnabled)

        val unmasked = ProfileSanitizer.applyConsentMask(
            decoded,
            repo.getPrivacyConsents().copy(allowExternalCfProxyRelay = true),
        )
        assertTrue((unmasked.nodes.first().kind as NodeKind.LocalCompat).telegramCfProxyEnabled)
    }

    @Test
    fun t07_clearingLearnedStrategiesPreservesProfilesAndKeystoreSecrets() {
        val storage = InMemoryProfileStorage()
        val secretStore = SecretStore(InMemorySecretBackend())
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val exec = ProfileCommandExecutor(
            profileRepo = repo,
            secretStore = secretStore,
            ownPackageName = "org.bootfi.android",
            validator = { ValidationReportDto(valid = true) },
        )
        repo.initialize(secretStore)

        val wgNode = NodeConfig(
            id = "wg_keep",
            name = "WG Keep",
            enabled = true,
            priority = 10,
            kind = NodeKind.WireGuard(
                endpointHost = "203.0.113.1",
                endpointPort = 51820,
                peerPublicKeyB64 = "peer_pub",
                privateKeyRef = "wg_priv_keep",
            ),
        )
        val res = exec.upsertNode(wgNode, mapOf(SecretSlot.WG_PRIVATE_KEY to "secret_priv_val"), expectedRevision = 1L)
        assertTrue(res is ProfileCommandResult.Success)

        repo.saveLearnedNetworkStrategy(
            "wifi:dns1",
            LearnedNetworkStrategy(desyncMode = TcpDesyncMode.MSS_SPLIT, updatedAtMs = 1234L),
        )
        assertEquals(1, repo.listLearnedNetworkStrategies().size)

        repo.clearLearnedNetworkStrategies()
        assertEquals(0, repo.listLearnedNetworkStrategies().size)

        val reloaded = repo.loadState(secretStore) as ProfileLoadResult.Ready
        val savedWg = reloaded.activeProfile.nodes.first { it.id == "wg_keep" }.kind as NodeKind.WireGuard
        assertEquals("secret_priv_val", secretStore.getSecret(savedWg.privateKeyRef))
    }

    @Test
    fun t07_outboundRegistryCoversAllCategoriesAndReflectsConsents() {
        val cats = OutboundEndpointRegistry.entries.map { it.category }.toSet()
        assertEquals(OutboundEndpointCategory.entries.toSet(), cats)
        OutboundEndpointRegistry.entries.forEach { entry ->
            assertTrue(entry.recipient.isNotBlank())
            assertTrue(entry.purpose.isNotBlank())
            assertTrue(entry.dataDisclosed.isNotBlank())
            assertTrue(entry.revocationEffect.isNotBlank())
        }

        val allOff = PrivacyConsentState(
            autoCheckUpdates = false,
            backgroundAutoTuneProbes = false,
            allowExternalCfProxyRelay = false,
            rememberNetworkStrategies = false,
        )
        val updatesEntry = OutboundEndpointRegistry.entries.first { it.category == OutboundEndpointCategory.UPDATES_CHECK }
        val probesEntry = OutboundEndpointRegistry.entries.first { it.category == OutboundEndpointCategory.ACTIVE_DPI_PROBES }
        val cfEntry = OutboundEndpointRegistry.entries.first { it.category == OutboundEndpointCategory.CF_PROXY_RELAY }
        assertFalse(updatesEntry.isEnabled(allOff))
        assertFalse(probesEntry.isEnabled(allOff))
        assertFalse(cfEntry.isEnabled(allOff))
        assertTrue(updatesEntry.isEnabled(allOff.copy(autoCheckUpdates = true)))
    }

    @Test
    fun t07_updaterUrlPolicyEnforcesHttpsGitHubHostsAndSafeRedirects() {
        assertTrue(UpdaterUrlPolicy.validateUrl("https://api.github.com/repos/a/b/releases/latest").isSuccess)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://objects.githubusercontent.com/pkg/app.apk").isSuccess)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://release-assets.githubusercontent.com/file.apk").isSuccess)

        assertTrue(UpdaterUrlPolicy.validateUrl("http://api.github.com/repos/a/b").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://user@api.github.com/repos/a/b").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("https://evil.example.com/app.apk").isFailure)
        assertTrue(UpdaterUrlPolicy.validateUrl("").isFailure)

        val origin = URL("https://github.com/a/b/releases/download/v0.3.0/app.apk")
        assertTrue(
            UpdaterUrlPolicy.resolveRedirectUrl(
                origin,
                "https://objects.githubusercontent.com/github-production-release-asset/app.apk",
            ).isSuccess,
        )
        assertTrue(UpdaterUrlPolicy.resolveRedirectUrl(origin, "http://objects.githubusercontent.com/a.apk").isFailure)
        assertTrue(UpdaterUrlPolicy.resolveRedirectUrl(origin, "https://attacker.tld/a.apk").isFailure)
        assertTrue(UpdaterUrlPolicy.resolveRedirectUrl(origin, null).isFailure)
    }

    @Test
    fun t07_updaterStreamReaderEnforcesLimitsCancellationAndSha256() {
        val payload = "BootFI release payload".toByteArray(Charsets.UTF_8)
        val expectedSha = MessageDigest.getInstance("SHA-256")
            .digest(payload)
            .joinToString("") { "%02x".format(it) }

        val out = ByteArrayOutputStream()
        val actualSha = UpdaterStreamReader.copyBoundedWithSha256(
            input = ByteArrayInputStream(payload),
            output = out,
            maxBytes = 1024L,
            totalHint = payload.size.toLong(),
            isCancelled = { false },
        )
        assertEquals(expectedSha, actualSha)
        assertEquals("BootFI release payload", out.toString(Charsets.UTF_8.name()))

        try {
            UpdaterStreamReader.readBoundedUtf8(ByteArrayInputStream(ByteArray(32)), maxBytes = 16L)
            fail("Expected UpdateSecurityException")
        } catch (err: UpdateSecurityException) {
            assertEquals("size_exceeded", err.code)
        }

        try {
            UpdaterStreamReader.copyBoundedWithSha256(
                input = ByteArrayInputStream(payload),
                output = ByteArrayOutputStream(),
                maxBytes = 1024L,
                totalHint = payload.size.toLong(),
                isCancelled = { true },
            )
            fail("Expected UpdateCancelledException")
        } catch (_: UpdateCancelledException) {
            // Expected cancellation.
        }

        val sums = Sha256ChecksumsParser.parse("$expectedSha  bootfi-v0.3.0-release.apk\n")
        assertEquals(expectedSha, sums["bootfi-v0.3.0-release.apk"])
    }

    @Test
    fun t07_apkSignatureComparatorRejectsTamperedDowngradedOrForeignApks() {
        val installed = ApkArchiveIdentity(
            packageName = "org.bootfi.android",
            versionCode = 3L,
            signingSha256Digests = setOf("aabbccdd"),
        )

        assertEquals(
            ApkSignatureComparator.CompatibilityResult.Compatible,
            ApkSignatureComparator.verify(
                installed,
                installed.copy(versionCode = 4L),
            ),
        )

        val mismatchPkg = ApkSignatureComparator.verify(
            installed,
            installed.copy(packageName = "org.evil.clone", versionCode = 4L),
        ) as ApkSignatureComparator.CompatibilityResult.Incompatible
        assertEquals("package_mismatch", mismatchPkg.code)

        val downgrade = ApkSignatureComparator.verify(
            installed,
            installed.copy(versionCode = 2L),
        ) as ApkSignatureComparator.CompatibilityResult.Incompatible
        assertEquals("downgrade_rejected", downgrade.code)

        val mismatchSig = ApkSignatureComparator.verify(
            installed,
            installed.copy(versionCode = 4L, signingSha256Digests = setOf("11223344")),
        ) as ApkSignatureComparator.CompatibilityResult.Incompatible
        assertEquals("signature_mismatch", mismatchSig.code)

        val missingSig = ApkSignatureComparator.verify(
            installed,
            installed.copy(versionCode = 4L, signingSha256Digests = emptySet()),
        ) as ApkSignatureComparator.CompatibilityResult.Incompatible
        assertEquals("missing_signature", missingSig.code)
    }

    @Test
    fun t16_smartDnsCatalogIsClearedAndStrippedByConsentMask() {
        val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(BootfiDefaultPresets.defaultServicesProfile())
        assertTrue(seeded.smartDnsCatalog.isEmpty())

        val withLegacySmartDns = seeded.copy(
            smartDnsCatalog = listOf(
                org.bootfi.android.model.SmartDnsProvider(
                    id = "legacy",
                    label = "legacy",
                    host = "dns.example.com",
                ),
            ),
        )
        val masked = ProfileSanitizer.applyConsentMask(
            withLegacySmartDns,
            PrivacyConsentState(allowSmartDnsRelay = true),
        )
        assertTrue(masked.smartDnsCatalog.isEmpty())
        assertFalse(OutboundEndpointRegistry.entries.any { it.category.name == "SMART_DNS_RELAY" })
    }

    @Test
    fun t17_cachedApkStoreReusesVerifiedApkAndPrunesStaleFiles() {
        val dir = Files.createTempDirectory("bootfi_upd_cache_test").toFile()
        try {
            val apkName = "bootfi-v1.0.2-release.apk"
            val apkFile = File(dir, apkName)
            apkFile.writeText("fake-apk-bytes-v102", Charsets.UTF_8)
            val sha = CachedApkStore.computeFileSha256(apkFile)
            CachedApkStore.writeMetadata(
                dir,
                CachedApkMetadata(
                    tag = "v1.0.2",
                    fileName = apkName,
                    sha256Hex = sha,
                    sizeBytes = apkFile.length(),
                ),
            )

            val hit = CachedApkStore.findValidCachedApk(dir, apkName, "v1.0.2")
            assertEquals(apkFile.absolutePath, hit?.first?.absolutePath)
            assertEquals(sha, hit?.second)

            assertNull(CachedApkStore.findValidCachedApk(dir, apkName, "v1.0.3"))
            assertNull(CachedApkStore.findValidCachedApk(dir, apkName, "v1.0.2", expectedSha256 = "0".repeat(64)))

            val staleApk = File(dir, "bootfi-v1.0.1-release.apk").apply { writeText("old") }
            val stalePart = File(dir, "bootfi-v1.0.2-release.apk.part").apply { writeText("partial") }
            CachedApkStore.pruneStaleApks(dir, keepFileName = apkName)
            assertTrue(apkFile.isFile)
            assertTrue(CachedApkStore.metadataFile(dir, apkName).isFile)
            assertFalse(staleApk.exists())
            assertFalse(stalePart.exists())

            apkFile.writeText("corrupted-bytes", Charsets.UTF_8)
            assertNull(CachedApkStore.findValidCachedApk(dir, apkName, "v1.0.2"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun t18_updateNotificationPolicyShowsModalOnceAndShowsTopBarBadgeAfter() {
        val updateV102 = AppUpdateInfo(
            latestTag = "v1.0.2",
            isUpdateAvailable = true,
            releaseNotes = "### Fixes\n- Cached APK",
            htmlUrl = "https://github.com/iliam317/BootFI/releases/tag/v1.0.2",
            apkAsset = GitHubAssetDto(
                name = "bootfi-v1.0.2-release.apk",
                downloadUrl = "https://github.com/iliam317/BootFI/releases/download/v1.0.2/bootfi-v1.0.2-release.apk",
                size = 12_000_000L,
            ),
            checksumsAsset = null,
        )

        assertTrue(UpdateNotificationPolicy.shouldAutoShowModal(updateV102, null, onboardingDone = true, needsRecovery = false))
        assertTrue(UpdateNotificationPolicy.shouldShowTopBarIndicator(updateV102, onboardingDone = true, needsRecovery = false))

        assertFalse(UpdateNotificationPolicy.shouldAutoShowModal(updateV102, "v1.0.2", onboardingDone = true, needsRecovery = false))
        assertTrue(UpdateNotificationPolicy.shouldShowTopBarIndicator(updateV102, onboardingDone = true, needsRecovery = false))

        val updateV103 = updateV102.copy(latestTag = "v1.0.3")
        assertTrue(UpdateNotificationPolicy.shouldAutoShowModal(updateV103, "v1.0.2", onboardingDone = true, needsRecovery = false))

        assertFalse(UpdateNotificationPolicy.shouldAutoShowModal(updateV102, null, onboardingDone = false, needsRecovery = false))
        assertFalse(UpdateNotificationPolicy.shouldShowTopBarIndicator(updateV102, onboardingDone = false, needsRecovery = false))
        assertFalse(UpdateNotificationPolicy.shouldShowTopBarIndicator(updateV102, onboardingDone = true, needsRecovery = true))
        assertFalse(UpdateNotificationPolicy.shouldShowTopBarIndicator(updateV102.copy(isUpdateAvailable = false), onboardingDone = true, needsRecovery = false))
    }

    @Test
    fun t19_releaseNotesFormatterStripsMarkdownAndRespectsLineLimit() {
        val raw = """
            ## Release v1.0.2
            ---
            - **Cached APK**: see [notes](https://example.com) and `SHA-256`
            * Extra bullet
        """.trimIndent()
        val formatted = ReleaseNotesFormatter.formatForDisplay(raw, maxLines = 3)
        assertEquals(
            listOf(
                "Release v1.0.2",
                "• Cached APK: see notes and SHA-256",
                "• Extra bullet",
            ),
            formatted,
        )
        assertTrue(ReleaseNotesFormatter.formatForDisplay("   \n---", maxLines = 10).isEmpty())
    }

    @Test
    fun t20_profileRepositoryPersistsPromptedTagAndCachedInfoWithoutExportLeak() {
        val storage = InMemoryProfileStorage()
        val secretStore = SecretStore(InMemorySecretBackend())
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val ready = repo.initialize(secretStore) as ProfileLoadResult.Ready
        val info = AppUpdateInfo(
            latestTag = "v1.0.2",
            isUpdateAvailable = true,
            releaseNotes = "- Update",
            htmlUrl = "https://github.com/iliam317/BootFI/releases/tag/v1.0.2",
            apkAsset = null,
            checksumsAsset = null,
            etag = "\"abc123\"",
            publishedAt = "2026-12-14T12:00:00Z",
        )
        repo.setLastPromptedUpdateTag("v1.0.2")
        repo.saveCachedUpdateInfo(info)

        assertEquals("v1.0.2", repo.getLastPromptedUpdateTag())
        assertEquals(info, repo.getCachedUpdateInfo())

        val exported = repo.exportProfileJson(ready.activeProfile)
        assertFalse(exported.contains("last_prompted_update_tag"))
        assertFalse(exported.contains("cached_update_info"))
    }

    @Test
    fun t21_whatsappProbeUsesFaviconAndMigratesLegacyRootProbe() {
        val base = DomainProfileDefaults.basePackProfile()
        val waProbe = base.rules.first { it.id == "whatsapp" }.probes.first { it.host == "web.whatsapp.com" }
        assertEquals("/favicon.ico", waProbe.httpPath)
        assertTrue(200 in waProbe.okHttpStatuses)
        assertTrue(400 in waProbe.okHttpStatuses)

        val legacyBase = base.copy(
            rules = base.rules.map { rule ->
                if (rule.id == "whatsapp") {
                    rule.copy(
                        probes = listOf(
                            org.bootfi.android.model.DomainProbeSpec(
                                host = "web.whatsapp.com",
                                httpPath = "/",
                                okHttpStatuses = listOf(200, 301, 302),
                            ),
                        ),
                    )
                } else {
                    rule
                }
            },
        )
        val profileWithLegacy = BootfiDefaultPresets.defaultServicesProfile().copy(
            domainProfiles = listOf(legacyBase),
        )
        val migrated = DomainProfileDefaults.seedDefaultsIfEmpty(profileWithLegacy)
        val migratedWaProbe = migrated.domainProfiles
            .first { it.id == DomainProfileDefaults.PACK_BASE_ID }
            .rules
            .first { it.id == "whatsapp" }
            .probes
            .first { it.host == "web.whatsapp.com" }
        assertEquals("/favicon.ico", migratedWaProbe.httpPath)
        assertEquals(listOf(200, 301, 302, 304, 400), migratedWaProbe.okHttpStatuses)

        val expectedMmgStatuses = listOf(200, 301, 302, 400, 401, 403, 404, 405, 410)
        val canonicalMmg = base.rules.first { it.id == "whatsapp" }.probes.first { it.host == "mmg.whatsapp.net" }
        assertEquals(expectedMmgStatuses, canonicalMmg.okHttpStatuses)

        val legacyMmgBase = base.copy(
            rules = base.rules.map { rule ->
                if (rule.id == "whatsapp") {
                    rule.copy(
                        probes = rule.probes.map { p ->
                            if (p.host == "mmg.whatsapp.net") {
                                p.copy(okHttpStatuses = listOf(200, 400, 403, 404))
                            } else {
                                p
                            }
                        },
                    )
                } else {
                    rule
                }
            },
        )
        val migratedMmg = DomainProfileDefaults.seedDefaultsIfEmpty(
            BootfiDefaultPresets.defaultServicesProfile().copy(domainProfiles = listOf(legacyMmgBase)),
        )
            .domainProfiles
            .first { it.id == DomainProfileDefaults.PACK_BASE_ID }
            .rules
            .first { it.id == "whatsapp" }
            .probes
            .first { it.host == "mmg.whatsapp.net" }
        assertEquals(expectedMmgStatuses, migratedMmg.okHttpStatuses)
    }

    @Test
    fun bug018_selectReleaseApkAssetPrefersReleaseApkOverDebugApk() {
        val debugFirst = listOf(
            GitHubAssetDto(name = "bootfi-v1.0.2-debug.apk", downloadUrl = "https://github.com/a/b/debug.apk"),
            GitHubAssetDto(name = "bootfi-v1.0.2-release.apk", downloadUrl = "https://github.com/a/b/release.apk"),
        )
        assertEquals(
            "bootfi-v1.0.2-release.apk",
            GitHubUpdater.selectReleaseApkAsset(debugFirst, buildChannel = "release")?.name,
        )

        val fallbackSingle = listOf(
            GitHubAssetDto(name = "SHA256SUMS.txt", downloadUrl = "https://github.com/a/b/SHA256SUMS.txt"),
            GitHubAssetDto(name = "BootFI.apk", downloadUrl = "https://github.com/a/b/BootFI.apk"),
        )
        assertEquals(
            "BootFI.apk",
            GitHubUpdater.selectReleaseApkAsset(fallbackSingle, buildChannel = "release")?.name,
        )
    }

    @Test
    fun t22_diagnosticsRequestEnforcesCfProxyConsentParityWithRuntimeProfile() {
        val rawProfile = BootfiDefaultPresets.defaultServicesProfile()
        // Raw default messengers compat still defaults telegramCfProxyEnabled=true in model,
        // so with allowExternalCfProxyRelay=false diagnostics MUST mask both compatProfile and nodes.
        val deniedConsent = PrivacyConsentState(allowExternalCfProxyRelay = false)
        val compatDenied = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(rawProfile, deniedConsent)
        assertFalse(compatDenied.telegramCfProxyEnabled)
        assertTrue(compatDenied.telegramWsBridge)

        val reqDenied = AutonomousStrategyPlanner.buildDiagnosticsRequest(
            profile = rawProfile,
            consents = deniedConsent,
            compat = NodeKind.LocalCompat(telegramCfProxyEnabled = true, telegramWsBridge = true),
            mode = org.bootfi.android.model.AvailabilityDiagMode.FULL,
        )
        assertFalse(reqDenied.compatProfile.telegramCfProxyEnabled)

        val allowedConsent = PrivacyConsentState(allowExternalCfProxyRelay = true)
        val compatAllowed = AutonomousStrategyPlanner.resolveEffectiveProbeCompat(rawProfile, allowedConsent)
        assertTrue(compatAllowed.telegramCfProxyEnabled)
        assertTrue(compatAllowed.telegramWsBridge)
    }
}
