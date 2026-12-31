package org.bootfi.android.model

enum class CloudflareProvisionStage(val stepNumber: Int) {
    VERIFY_TOKEN(1),
    CHECK_SUBDOMAIN(2),
    ENSURE_KV(3),
    UPLOAD_WORKER(4),
    SET_SECRET(5),
    ENABLE_ROUTE(6),
    VERIFY_EDGE(7),
}

enum class ProvisionStepStatus {
    PENDING,
    RUNNING,
    DONE,
    SKIPPED,
    WAITING_INPUT,
    FAILED,
}

data class ProvisionStageState(
    val stage: CloudflareProvisionStage,
    val status: ProvisionStepStatus = ProvisionStepStatus.PENDING,
    val detail: String? = null,
    val durationMs: Long? = null,
)

data class CloudflareAccountOption(
    val id: String,
    val name: String,
)

sealed class CloudflareProvisionOutcome {
    data class Success(
        val workerBaseUrl: String,
        val scriptName: String,
        val accountId: String,
        val accountName: String,
        val relayToken: String,
        val kvNamespaceId: String?,
        val capabilities: PersonalWorkerCapabilitiesDto?,
        val diagResult: PersonalWorkerDiagResultDto?,
    ) : CloudflareProvisionOutcome()

    data class NeedsAccountSelection(
        val accounts: List<CloudflareAccountOption>,
    ) : CloudflareProvisionOutcome()

    data class NeedsSubdomain(
        val accountId: String,
        val accountName: String,
    ) : CloudflareProvisionOutcome()

    data class Cancelled(
        val stage: CloudflareProvisionStage,
    ) : CloudflareProvisionOutcome()

    data class Failure(
        val stage: CloudflareProvisionStage,
        val errorCode: Int?,
        val messageRu: String,
        val messageEn: String,
    ) : CloudflareProvisionOutcome()
}

data class CloudflareAutoDeployUiState(
    val inProgress: Boolean = false,
    val isUpdateMode: Boolean = false,
    val stages: List<ProvisionStageState> = defaultStages(),
    val availableAccounts: List<CloudflareAccountOption> = emptyList(),
    val selectedAccountId: String? = null,
    val needsSubdomain: Boolean = false,
    val deployedUrl: String? = null,
    val deployedEdgeSummary: String? = null,
    val deployedDiagOk: Boolean? = null,
    val deployedDiagThrottle16k: Boolean = false,
    val kvCreated: Boolean = false,
    val tokenClearedFromMemory: Boolean = false,
    val errorMessage: String? = null,
    val failedStage: CloudflareProvisionStage? = null,
) {
    fun completedStageCount(): Int =
        stages.count { it.status == ProvisionStepStatus.DONE || it.status == ProvisionStepStatus.SKIPPED }

    companion object {
        fun defaultStages(): List<ProvisionStageState> =
            CloudflareProvisionStage.entries.map { ProvisionStageState(stage = it) }
    }
}
