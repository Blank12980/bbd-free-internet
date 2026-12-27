package org.bootfi.android.data

import org.bootfi.android.model.CURRENT_CONTAINER_VERSION
import org.bootfi.android.model.CURRENT_PRESET_BASE_VERSION
import org.bootfi.android.model.NodeConfig
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.OperationJournalEntry
import org.bootfi.android.model.OperationPhase
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileContainerV2
import org.bootfi.android.model.ProfilePresetOrigin
import org.bootfi.android.model.StoredProfileRecord
import org.bootfi.android.model.ValidationErrorDto
import org.bootfi.android.model.ValidationReportDto
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class SecretSlot {
    WG_PRIVATE_KEY,
    WG_PRESHARED_KEY,
    PROXY_PASSWORD,
    WSS_AUTH_TOKEN,
    XDRIVE_S3_SECRET_KEY,
    PROXY_POOL_VLESS_UUID,
}

enum class ImportApplyMode {
    CREATE_NEW,
    REPLACE_SELECTED,
}

data class UndoRecord(
    val opId: String,
    val profileId: String,
    val expectedRevisionAfterOp: Long,
    val previousProfile: ProfileConfig,
    val expiresAtMs: Long,
    val expectedActiveProfileIdAfterOp: String = profileId,
    val previousActiveProfileId: String? = null,
    val previousPresetOrigin: ProfilePresetOrigin? = null,
    val overwrittenTargetRecord: StoredProfileRecord? = null,
    val isPresetApply: Boolean = false,
    val isDeletedProfileRestore: Boolean = false,
)

sealed class ProfileCommandResult {
    data class Success(
        val activeProfile: ProfileConfig,
        val savedProfiles: List<ProfileConfig>,
        val opId: String,
        val undoOpId: String? = null,
        val nodesRequiringKeys: List<String> = emptyList(),
    ) : ProfileCommandResult()

    data class ValidationFailed(val errors: List<ValidationErrorDto>) : ProfileCommandResult()
    data class RevisionConflict(val expectedRevision: Long, val actualRevision: Long) : ProfileCommandResult()
    data class UndoConflict(val reasonCode: String) : ProfileCommandResult()
    data object UndoExpired : ProfileCommandResult()
    data class StorageOrSecretError(val code: String, val message: String) : ProfileCommandResult()
}
