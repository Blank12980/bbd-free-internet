package org.bootfi.android

import kotlinx.serialization.encodeToString
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.data.BootfiJson
import org.bootfi.android.data.BootfiStrictJson
import org.bootfi.android.data.BoundedDocumentIo
import org.bootfi.android.data.ConfigParsers
import org.bootfi.android.data.DocumentReadResult
import org.bootfi.android.data.ImportApplyMode
import org.bootfi.android.data.InMemoryProfileStorage
import org.bootfi.android.data.InMemorySecretBackend
import org.bootfi.android.data.NetworkKnowledgeStore
import org.bootfi.android.data.PresetMigrationEngine
import org.bootfi.android.data.ProfileCommandExecutor
import org.bootfi.android.data.ProfileCommandResult
import org.bootfi.android.data.ProfileDecodeResult
import org.bootfi.android.data.ProfileRepository
import org.bootfi.android.data.ProfileSanitizer
import org.bootfi.android.data.ProfileSchemaCodec
import org.bootfi.android.data.QualityHistoryStore
import org.bootfi.android.data.SecretExportResult
import org.bootfi.android.data.SecretReadResult
import org.bootfi.android.data.SecretSlot
import org.bootfi.android.data.SecretStore
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.HistoryRetentionPolicy
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NetworkConfidence
import org.bootfi.android.model.NetworkKnowledgeEntryV2
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.OperationJournalEntry
import org.bootfi.android.model.OperationPhase
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileContainerV2
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.QualityEventCategory
import org.bootfi.android.model.RecoveryReason
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.SmartDnsProvider
import org.bootfi.android.model.StoredProfileRecord
import org.bootfi.android.model.TcpDesyncMode
import org.bootfi.android.model.ValidationErrorDto
import org.bootfi.android.model.ValidationReportDto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class StorageMigrationAndSecretsTests {
    private val alwaysValidValidator: (ProfileConfig) -> ValidationReportDto = {
        ValidationReportDto(valid = true)
    }

    @Test
    fun t02_cleanInstallCreatesOnceAndLegacySelectiveBlockLanPreserved() {
        // 1. Clean install creates once; repeated initialize() keeps revision and canonical export identical.
        val cleanStorage = InMemoryProfileStorage()
        val repo1 = ProfileRepository(cleanStorage, "org.bootfi.android")
        assertEquals(ProfileLoadResult.FirstRun, repo1.loadState())
        val firstInit = repo1.initialize() as ProfileLoadResult.Ready
        val export1 = repo1.exportProfileJson(firstInit.activeProfile)
        val secondInit = repo1.initialize() as ProfileLoadResult.Ready
        val export2 = repo1.exportProfileJson(secondInit.activeProfile)
        assertEquals(firstInit.activeProfile.revision, secondInit.activeProfile.revision)
        assertEquals(export1, export2)

        // 2. Legacy preset with Selective + Block LAN must NOT be overwritten on migration.
        val legacyStorage = InMemoryProfileStorage()
        val customPreset = BootfiDefaultPresets.defaultServicesProfile().copy(
            revision = 7L,
            killSwitch = KillSwitchMode.SELECTIVE,
            lanPolicy = LanPolicy.BLOCK,
            dns = DnsConfig.DoT(host = "dns.quad9.net", port = 853, bootstrapIps = listOf("9.9.9.9")),
        )
        legacyStorage.putString("active_profile_v1", BootfiJson.encodeToString(customPreset))
        legacyStorage.putString("preset_migration_ver", "2")

        val migratedRepo = ProfileRepository(legacyStorage, "org.bootfi.android")
        val migrated = migratedRepo.initialize() as ProfileLoadResult.Ready
        assertEquals(KillSwitchMode.SELECTIVE, migrated.activeProfile.killSwitch)
        assertEquals(LanPolicy.BLOCK, migrated.activeProfile.lanPolicy)
        assertTrue(migrated.activeProfile.dns is DnsConfig.DoT)
    }

    @Test
    fun t02_threeWayPresetMigrationPreservesUserCustomizedLocalCompatNode() {
        val storage = InMemoryProfileStorage()
        val customizedLegacy = ProfileConfig(
            profileId = BootfiDefaultPresets.PRESET_SERVICES_ID,
            name = "YouTube · Telegram · Discord · WhatsApp",
            revision = 5L,
            nodes = listOf(
                NodeConfig(
                    id = "compat_video",
                    name = "YouTube & Видео",
                    enabled = false,
                    priority = 5,
                    kind = NodeKind.LocalCompat(
                        desyncMode = TcpDesyncMode.OOB,
                        blockQuic443 = false,
                    ),
                ),
                NodeConfig.directDefault(),
            ),
        )
        storage.putString("active_profile_v1", BootfiJson.encodeToString(customizedLegacy))
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val ready = repo.initialize() as ProfileLoadResult.Ready
        val compat = ready.activeProfile.nodes.first { it.id == "compat_video" }
        assertFalse(compat.enabled)
        assertEquals(5, compat.priority)
        val kind = compat.kind as NodeKind.LocalCompat
        assertEquals(TcpDesyncMode.OOB, kind.desyncMode)
        assertFalse(kind.blockQuic443)
    }

    @Test
    fun t02_corruptActiveJsonWithReadableCopyRequiresRecoveryAndNeverFallsBackToFactory() {
        val storage = InMemoryProfileStorage()
        val goodStrict = ProfileConfig(
            profileId = "strict_work",
            name = "Strict Work",
            revision = 4L,
            killSwitch = KillSwitchMode.STRICT,
            lanPolicy = LanPolicy.BLOCK,
        )
        storage.putString("active_profile_v1", "{corrupt_json_truncated")
        storage.putString("last_good_profile_v1", BootfiJson.encodeToString(goodStrict))

        val repo = ProfileRepository(storage, "org.bootfi.android")
        val state = repo.initialize()
        assertTrue("Corrupt active profile must yield NeedsRecovery, got $state", state is ProfileLoadResult.NeedsRecovery)
        val rec = state as ProfileLoadResult.NeedsRecovery
        assertEquals(RecoveryReason.CORRUPT_ACTIVE_PROFILE, rec.reason)
        assertFalse(rec.originalRestrictionKnown)
        assertEquals("strict_work", rec.candidateCopy?.profileId)
        // Corrupt raw data must remain preserved untouched!
        assertEquals("{corrupt_json_truncated", storage.getString("active_profile_v1"))
    }

    @Test
    fun t02_unsupportedFutureSchemaAndUnknownFieldsAreRejected() {
        val futureJson = """{"schema_version": 99, "profile_id": "future", "name": "Future"}"""
        val decoded = ProfileSchemaCodec.decodePortableProfile(futureJson, "org.bootfi.android")
        assertTrue(decoded is ProfileDecodeResult.UnsupportedVersion)

        val unknownFieldJson = """{"schema_version": 1, "profile_id": "x", "unknown_restriction": true}"""
        val strictRes = ProfileSchemaCodec.decodePortableProfile(unknownFieldJson, "org.bootfi.android")
        assertTrue(strictRes is ProfileDecodeResult.Invalid)

        val storage = InMemoryProfileStorage()
        storage.putString("active_profile_v1", futureJson)
        val repo = ProfileRepository(storage, "org.bootfi.android")
        assertTrue(repo.initialize() is ProfileLoadResult.UnsupportedVersion)
    }

    @Test
    fun t02_checksumMismatchDetectedAndAtomicWriteFailurePreservesPreviousGeneration() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val initial = (repo.initialize() as ProfileLoadResult.Ready).activeProfile

        // Fail commit on final container write -> saveActive fails closed and previous container stays valid.
        storage.failOnWriteKeys += ProfileRepository.KEY_CONTAINER_V2
        assertTrue(runCatching { repo.saveActive(initial.copy(name = "BrokenWrite")) }.isFailure)
        storage.failOnWriteKeys.clear()
        val afterFailedWrite = repo.loadState() as ProfileLoadResult.Ready
        assertEquals(initial.name, afterFailedWrite.activeProfile.name)

        // Tamper stored container checksum -> NeedsRecovery(CHECKSUM_MISMATCH).
        val container = repo.loadContainerOrNull()!!
        storage.putString(
            ProfileRepository.KEY_CONTAINER_V2,
            BootfiStrictJson.encodeToString(container.copy(checksumSha256 = "0000deadbeef")),
        )
        val tampered = repo.loadState()
        assertTrue(tampered is ProfileLoadResult.NeedsRecovery)
        assertEquals(RecoveryReason.CHECKSUM_MISMATCH, (tampered as ProfileLoadResult.NeedsRecovery).reason)
    }

    @Test
    fun t03_nodeDeletionAndUndoNeverEraseOtherProfileOrSharedSecrets() {
        val storage = InMemoryProfileStorage()
        val secretBackend = InMemorySecretBackend()
        val secretStore = SecretStore(secretBackend)
        val repo = ProfileRepository(storage, "org.bootfi.android")
        var now = 1_000L
        val exec = ProfileCommandExecutor(repo, secretStore, "org.bootfi.android", alwaysValidValidator, { now })

        secretStore.saveSecretChecked("ref_A", "SECRET_CANARY_A")
        secretStore.saveSecretChecked("ref_B", "SECRET_CANARY_B")
        secretStore.saveSecretChecked("ref_C_shared", "SECRET_CANARY_C")

        val nodeA = NodeConfig(
            id = "shared_node_id",
            name = "Node A",
            kind = NodeKind.Socks5("a.example", 1080, "u", passwordRef = "ref_A", allowInsecurePlaintextAuth = true),
        )
        val nodeB = NodeConfig(
            id = "shared_node_id",
            name = "Node B",
            kind = NodeKind.Socks5("b.example", 1080, "u", passwordRef = "ref_B", allowInsecurePlaintextAuth = true),
        )
        val nodeC = NodeConfig(
            id = "node_c",
            name = "Node C",
            kind = NodeKind.Socks5("c.example", 1080, "u", passwordRef = "ref_C_shared", allowInsecurePlaintextAuth = true),
        )
        val nodeAAlsoShared = NodeConfig(
            id = "node_a_shared",
            name = "Node A Shared",
            kind = NodeKind.Socks5("c2.example", 1080, "u", passwordRef = "ref_C_shared", allowInsecurePlaintextAuth = true),
        )

        repo.saveNamedProfile(ProfileConfig(profileId = "prof_B", name = "B", nodes = listOf(nodeB, NodeConfig.directDefault())))
        repo.saveNamedProfile(ProfileConfig(profileId = "prof_C", name = "C", nodes = listOf(nodeC, NodeConfig.directDefault())))
        repo.saveActive(ProfileConfig(profileId = "prof_A", name = "A", nodes = listOf(nodeA, nodeAAlsoShared, NodeConfig.directDefault())))

        // Delete nodeA -> Undo keeps ref_A alive, then Undo restores it.
        val del1 = exec.deleteNode("shared_node_id") as ProfileCommandResult.Success
        assertEquals("SECRET_CANARY_A", secretStore.getSecret("ref_A"))
        val undoRes = exec.undo(del1.undoOpId!!)
        assertTrue(undoRes is ProfileCommandResult.Success)
        assertEquals("SECRET_CANARY_A", secretStore.getSecret("ref_A"))

        // Delete nodeA and nodeAAlsoShared permanently after Undo expires:
        exec.deleteNode("shared_node_id")
        exec.deleteNode("node_a_shared")
        now += 20_000L
        exec.pruneExpiredUndoAndOrphans()

        // ref_A was exclusively in A -> deleted; ref_B (in prof_B) and ref_C_shared (in prof_C) MUST survive!
        assertEquals(SecretReadResult.Missing, secretStore.readSecret("ref_A"))
        assertEquals("SECRET_CANARY_B", secretStore.getSecret("ref_B"))
        assertEquals("SECRET_CANARY_C", secretStore.getSecret("ref_C_shared"))
    }

    @Test
    fun t03_invalidEditAndSecretRotationAndImportIsolationAndKeystoreLockStates() {
        val storage = InMemoryProfileStorage()
        val secretBackend = InMemorySecretBackend()
        val secretStore = SecretStore(secretBackend)
        val repo = ProfileRepository(storage, "org.bootfi.android")

        var rejectNext = false
        val validator: (ProfileConfig) -> ValidationReportDto = {
            if (rejectNext) {
                ValidationReportDto(
                    valid = false,
                    errors = listOf(ValidationErrorDto("nodes[0]", "invalid_address", "Bad host")),
                )
            } else {
                ValidationReportDto(valid = true)
            }
        }
        val exec = ProfileCommandExecutor(repo, secretStore, "org.bootfi.android", validator)

        secretStore.saveSecretChecked("orig_pw_ref", "SECRET_ORIG_PW")
        val initialNode = NodeConfig(
            id = "s5_1",
            name = "Socks",
            kind = NodeKind.Socks5("1.2.3.4", 1080, "user", passwordRef = "orig_pw_ref", allowInsecurePlaintextAuth = true),
        )
        repo.saveActive(ProfileConfig(profileId = "p1", nodes = listOf(initialNode, NodeConfig.directDefault())))

        // 1. Invalid form with new password must leave old secret and revision untouched!
        rejectNext = true
        val failRes = exec.upsertNode(
            initialNode.copy(name = "Broken"),
            newSecrets = mapOf(SecretSlot.PROXY_PASSWORD to "SECRET_NEW_BAD"),
        )
        assertTrue(failRes is ProfileCommandResult.ValidationFailed)
        assertEquals("SECRET_ORIG_PW", secretStore.getSecret("orig_pw_ref"))
        assertFalse(secretBackend.listRefs().any { secretStore.getSecret(it) == "SECRET_NEW_BAD" })

        // 2. Valid password change rotates to a NEW opaque ref.
        rejectNext = false
        val okRes = exec.upsertNode(
            initialNode,
            newSecrets = mapOf(SecretSlot.PROXY_PASSWORD to "SECRET_ROTATED_PW"),
        ) as ProfileCommandResult.Success
        val newRef = (okRes.activeProfile.nodes.first { it.id == "s5_1" }.kind as NodeKind.Socks5).passwordRef!!
        assertNotEquals("orig_pw_ref", newRef)
        assertEquals("SECRET_ROTATED_PW", secretStore.getSecret(newRef))

        // 3. Importing a profile with matching local ref name NEVER binds to local secret!
        val foreignProfile = ProfileConfig(
            profileId = "foreign",
            name = "Foreign",
            nodes = listOf(
                NodeConfig(
                    id = "s5_foreign",
                    name = "ForeignS5",
                    kind = NodeKind.Socks5("9.9.9.9", 1080, "u", passwordRef = newRef, allowInsecurePlaintextAuth = true),
                ),
                NodeConfig.directDefault(),
            ),
        )
        val impRes = exec.importProfile(foreignProfile, ImportApplyMode.CREATE_NEW) as ProfileCommandResult.Success
        val importedRef = (impRes.activeProfile.nodes.first { it.id == "s5_foreign" }.kind as NodeKind.Socks5).passwordRef!!
        assertNotEquals(newRef, importedRef)
        assertEquals(SecretReadResult.Missing, secretStore.readSecret(importedRef))
        assertTrue("s5_foreign" in impRes.nodesRequiringKeys)

        // 4. Keystore lock & corrupted ref do not auto-delete and report distinct states; partial list blocks GC.
        secretBackend.temporarilyUnavailableRefs += newRef
        val lockedExport = secretStore.exportForNativeChecked(setOf(newRef)) as SecretExportResult.Incomplete
        assertTrue(newRef in lockedExport.temporarilyUnavailableRefs)

        secretBackend.failListRefs = true
        secretStore.pruneUnreferenced(emptySet(), storageComplete = true)
        secretBackend.failListRefs = false
        secretBackend.temporarilyUnavailableRefs.clear()
        assertEquals("SECRET_ROTATED_PW", secretStore.getSecret(newRef))
    }

    @Test
    fun t03_crashJournalRecoveryIsIdempotentAcrossPhases() {
        val storage = InMemoryProfileStorage()
        val secretBackend = InMemorySecretBackend()
        val secretStore = SecretStore(secretBackend)
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val exec = ProfileCommandExecutor(repo, secretStore, "org.bootfi.android", alwaysValidValidator)

        repo.initialize(secretStore)
        secretStore.saveSecretChecked("staged_orphan", "ORPHAN_SECRET")
        repo.writeOperationJournal(
            OperationJournalEntry(
                opId = "op_crash",
                opType = "upsert_node",
                phase = OperationPhase.SECRETS_WRITTEN,
                prevGeneration = 1L,
                nextGeneration = 2L,
                stagedSecretRefs = setOf("staged_orphan"),
            ),
        )
        assertTrue(exec.recoverPendingJournal())
        assertTrue(exec.recoverPendingJournal()) // idempotent
        assertEquals(SecretReadResult.Missing, secretStore.readSecret("staged_orphan"))
        assertEquals(null, repo.readOperationJournal())
    }

    @Test
    fun t15_boundedDocumentIoEnforcesSizeUtf8DepthAndCancellation() {
        val limit = 16
        val exact = ByteArray(limit) { 'a'.code.toByte() }
        val over = ByteArray(limit + 1) { 'a'.code.toByte() }

        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream(exact), limit) is DocumentReadResult.Success)
        assertTrue(BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream(over), limit) is DocumentReadResult.TooLarge)

        val badUtf8 = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0xFD.toByte())
        assertEquals(DocumentReadResult.InvalidUtf8, BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream(badUtf8), 64))

        assertEquals(
            DocumentReadResult.Cancelled,
            BoundedDocumentIo.readBoundedUtf8(ByteArrayInputStream(exact), 64, isCancelled = { true }),
        )

        val deepJson = buildString {
            repeat(20) { append("{\"a\":") }
            append("1")
            repeat(20) { append("}") }
        }
        val depthCheck = BoundedDocumentIo.validateJsonObjectBounded(deepJson, 4096, maxDepth = 16)
        assertTrue(depthCheck.isFailure)
        assertEquals("json_too_deep", depthCheck.exceptionOrNull()?.message)
    }

    @Test
    fun t16_wssRelayParsingSecretIsolationAndExportRedaction() {
        val parsed = ConfigParsers.parseImportText(
            "wss://relay.example.com:8443/tunnel?token=SECRET_WSS_TOKEN&sni=cdn.example.com&desync=split#MyRelay",
        ).getOrThrow()
        val relayKind = parsed.node.kind as NodeKind.WssRelay
        assertEquals("MyRelay", parsed.node.name)
        assertEquals("wss://relay.example.com:8443/tunnel", relayKind.url)
        assertEquals("cdn.example.com", relayKind.sniOverride)
        assertEquals(TcpDesyncMode.SPLIT, relayKind.desyncMode)
        val tokRef = relayKind.authTokenRef!!
        assertEquals("SECRET_WSS_TOKEN", parsed.secrets[tokRef])

        val storage = InMemoryProfileStorage()
        val secretBackend = InMemorySecretBackend()
        val secretStore = SecretStore(secretBackend)
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val exec = ProfileCommandExecutor(
            profileRepo = repo,
            secretStore = secretStore,
            ownPackageName = "org.bootfi.android",
            validator = { ValidationReportDto(valid = true) },
        )
        repo.initialize(secretStore)

        val saveRes = exec.upsertNode(
            node = parsed.node,
            newSecrets = mapOf(SecretSlot.WSS_AUTH_TOKEN to "SECRET_WSS_TOKEN"),
        ) as ProfileCommandResult.Success
        val savedRelay = saveRes.activeProfile.nodes.first { it.id == parsed.node.id }.kind as NodeKind.WssRelay
        val savedTokRef = savedRelay.authTokenRef!!
        assertTrue(savedTokRef in ProfileSanitizer.collectSecretRefs(saveRes.activeProfile))
        assertEquals("SECRET_WSS_TOKEN", secretStore.getSecret(savedTokRef))

        val exported = repo.exportProfileJson(saveRes.activeProfile)
        assertFalse(exported.contains("SECRET_WSS_TOKEN"))
        assertTrue(exported.contains(savedTokRef))

        val foreign = ProfileConfig(
            profileId = "foreign_wss",
            name = "ForeignWSS",
            nodes = listOf(saveRes.activeProfile.nodes.first { it.id == parsed.node.id }, NodeConfig.directDefault()),
        )
        val imp = exec.importProfile(foreign, ImportApplyMode.CREATE_NEW) as ProfileCommandResult.Success
        val importedRef = (imp.activeProfile.nodes.first { it.id == parsed.node.id }.kind as NodeKind.WssRelay).authTokenRef!!
        assertNotEquals(savedTokRef, importedRef)
        assertTrue(ProfileSchemaCodec.isUnboundImportRef(importedRef))
        assertTrue(parsed.node.id in imp.nodesRequiringKeys)
    }

    @Test
    fun bug023_bug024_bug025_storeThreadSafetyMonotonicHistoryAndThreeWaySmartDns() {
        // BUG-023 + BUG-024: Concurrent reads/writes on NetworkKnowledgeStore and monotonic QualityHistoryStore IDs
        val storage = InMemoryProfileStorage()
        val knowledge = NetworkKnowledgeStore(storage)
        val now = 1_700_000_000_000L
        val errors = java.util.Collections.synchronizedList(mutableListOf<Throwable>())
        val workers = (0 until 4).map { t ->
            Thread {
                runCatching {
                    for (i in 0 until 25) {
                        knowledge.put(
                            entry = NetworkKnowledgeEntryV2(
                                networkKey = "wifi:k_${t}_$i",
                                desyncMode = TcpDesyncMode.SPLIT,
                                updatedAtMs = now + i,
                                confidence = NetworkConfidence.CONTINUOUS_LINK,
                            ),
                            rememberPersistent = true,
                            nowMs = now + 100L,
                        )
                        knowledge.count(true, now + 100L)
                    }
                }.onFailure { errors += it }
            }
        }
        workers.forEach { it.start() }
        workers.forEach { it.join() }
        assertTrue("Expected zero concurrency exceptions: $errors", errors.isEmpty())

        // Re-creating QualityHistoryStore across restarts continues strictly increasing IDs
        val hist1 = QualityHistoryStore(storage)
        val e1 = hist1.record(QualityEventCategory.PROBES, "passed", retention = HistoryRetentionPolicy.DAYS_7, nowMs = now)
        val e2 = hist1.record(QualityEventCategory.PROBES, "passed", retention = HistoryRetentionPolicy.DAYS_7, nowMs = now + 10)
        assertTrue(e2.id > e1.id)

        val hist2 = QualityHistoryStore(storage)
        val e3 = hist2.record(QualityEventCategory.PROBES, "passed", retention = HistoryRetentionPolicy.DAYS_7, nowMs = now + 20)
        assertTrue("Restarted store ID ${e3.id} must exceed persisted max ${e2.id}", e3.id > e2.id)

        // BUG-025: 3-way merge preserves user-customized smartDnsCatalog and updates untouched factory catalog
        val base = BootfiDefaultPresets.defaultServicesProfile()
        val oldDns = listOf(SmartDnsProvider(id = "old1", label = "Old DNS", host = "old.example"))
        val newDns = listOf(SmartDnsProvider(id = "new1", label = "New DNS", host = "new.example"))
        val customDns = listOf(SmartDnsProvider(id = "custom1", label = "Custom DNS", host = "dns.custom.example"))

        val preservedOutcome = PresetMigrationEngine.threeWayMigrateBuiltinPreset(
            current = base.copy(smartDnsCatalog = customDns),
            oldBase = base.copy(smartDnsCatalog = oldDns),
            newBase = base.copy(smartDnsCatalog = newDns),
            existingOrigin = null,
        )
        assertEquals(customDns, preservedOutcome.profile.smartDnsCatalog)

        val updatedOutcome = PresetMigrationEngine.threeWayMigrateBuiltinPreset(
            current = base.copy(smartDnsCatalog = oldDns),
            oldBase = base.copy(smartDnsCatalog = oldDns),
            newBase = base.copy(smartDnsCatalog = newDns),
            existingOrigin = null,
        )
        assertEquals(newDns, updatedOutcome.profile.smartDnsCatalog)
    }

    @Test
    fun iter2_configParsersPreservePlusAndDecodeRawFragment() {
        val vless = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=tls&sni=cdn.example.com&path=%2Fws%2Ba%20b#Node+One%20%2B%20Fast"
        val parsed = ConfigParsers.parseImportText(vless).getOrThrow()
        val kind = parsed.node.kind as NodeKind.Vless
        assertEquals("/ws+a b", kind.path)
        assertEquals("Node+One + Fast", parsed.node.name)
    }

    @Test
    fun iter2_presetUndoRestoresPreviousActiveProfileAndOrigin() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val secretStore = SecretStore(InMemorySecretBackend())
        val exec = ProfileCommandExecutor(
            repo,
            secretStore,
            "org.bootfi.android",
            validator = alwaysValidValidator,
        )
        // First apply the builtin preset once and customize it so overwriting it is also covered.
        val firstApply = exec.applyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) as ProfileCommandResult.Success
        val presetId = firstApply.activeProfile.profileId
        exec.editActiveProfile { it.copy(name = "Edited Preset") }

        val customCreated = exec.createNamedProfile("My Custom") as ProfileCommandResult.Success
        val customId = customCreated.activeProfile.profileId

        val applied = exec.applyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) as ProfileCommandResult.Success
        assertNotNull(applied.undoOpId)
        assertEquals(presetId, applied.activeProfile.profileId)

        val undone = exec.undo(applied.undoOpId!!) as ProfileCommandResult.Success
        assertEquals(customId, undone.activeProfile.profileId)
        assertEquals("My Custom", undone.activeProfile.name)
        val container = repo.loadContainerOrNull()!!
        val restoredTarget = container.profiles.firstOrNull { it.profile.profileId == presetId }
        assertNotNull(restoredTarget)
        assertEquals("Edited Preset", restoredTarget!!.profile.name)
        assertEquals(BootfiDefaultPresets.PRESET_SERVICES_ID, restoredTarget.presetOrigin?.presetId)
    }

    @Test
    fun iter3_commitPreservePrevious_overwrittenSecretGuard_and_configParsersEmojiIpv6() {
        val storage = InMemoryProfileStorage()
        val repo = ProfileRepository(storage, "org.bootfi.android")
        val p1 = ProfileConfig(profileId = "p1", name = "First", revision = 1)
        val c1 = ProfileContainerV2(
            generation = 1,
            activeProfileId = "p1",
            profiles = listOf(StoredProfileRecord(profile = p1, userRevision = 1, updatedAtMs = 1L)),
        )
        assertTrue(repo.commitContainerAtomically(c1))
        val p2 = p1.copy(name = "Second", revision = 2)
        val c2 = c1.copy(
            generation = 2,
            profiles = listOf(StoredProfileRecord(profile = p2, userRevision = 2, updatedAtMs = 2L)),
        )
        assertTrue(repo.commitContainerAtomically(c2))
        val savedPrevBefore = storage.getString(ProfileRepository.KEY_CONTAINER_V2_PREV)
        assertNotNull(savedPrevBefore)
        val p3 = p1.copy(name = "Third", revision = 3)
        val c3 = c2.copy(
            generation = 3,
            profiles = listOf(StoredProfileRecord(profile = p3, userRevision = 3, updatedAtMs = 3L)),
        )
        assertTrue(repo.commitContainerAtomically(c3, preservePrevious = false))
        assertEquals(savedPrevBefore, storage.getString(ProfileRepository.KEY_CONTAINER_V2_PREV))

        // Overwritten preset target secret must survive undo/prune cycles.
        val s2 = InMemoryProfileStorage()
        val r2 = ProfileRepository(s2, "org.bootfi.android")
        val sec = SecretStore(InMemorySecretBackend())
        val exec = ProfileCommandExecutor(r2, sec, "org.bootfi.android", validator = alwaysValidValidator)
        val firstApply = exec.applyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) as ProfileCommandResult.Success
        val presetId = firstApply.activeProfile.profileId
        val secretRef = "preset_node_pw"
        assertTrue(sec.saveSecretChecked(secretRef, "super-secret-value"))
        exec.editActiveProfile { p ->
            p.copy(
                nodes = p.nodes + NodeConfig(
                    id = "px_saved",
                    name = "Saved Proxy",
                    kind = NodeKind.Socks5(host = "proxy.example.com", port = 1080, passwordRef = secretRef),
                ),
            )
        }
        exec.createNamedProfile("Custom Active")
        val reApply = exec.applyBuiltinPreset(BootfiDefaultPresets.PRESET_SERVICES_ID) as ProfileCommandResult.Success
        assertNotNull(reApply.undoOpId)
        val undone = exec.undo(reApply.undoOpId!!) as ProfileCommandResult.Success
        assertEquals("Custom Active", undone.activeProfile.name)
        assertTrue(sec.readSecret(secretRef) is SecretReadResult.Present)
        val restoredPreset = r2.loadContainerOrNull()!!.profiles.first { it.profile.profileId == presetId }
        assertTrue(restoredPreset.profile.nodes.any { it.id == "px_saved" })

        // ConfigParsers emoji UTF-16 surrogate pair fragment + IPv6 WSS bracketing.
        val vlessEmoji = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=tls#%F0%9F%87%BA%F0%9F%87%B8%20US"
        val parsedEmoji = ConfigParsers.parseImportText(vlessEmoji).getOrThrow()
        assertEquals("\uD83C\uDDFA\uD83C\uDDF8 US", parsedEmoji.node.name)

        val wssV6 = ConfigParsers.parseImportText("wss://[2001:db8::1]:8443/tunnel").getOrThrow()
        assertEquals("wss://[2001:db8::1]:8443/tunnel", (wssV6.node.kind as NodeKind.WssRelay).url)
    }
}
