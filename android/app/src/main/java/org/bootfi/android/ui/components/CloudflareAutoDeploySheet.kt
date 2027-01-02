package org.bootfi.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.CloudflareApiProvisioner
import org.bootfi.android.model.CloudflareAutoDeployUiState
import org.bootfi.android.model.CloudflareProvisionStage
import org.bootfi.android.model.PersonalWorkerRoles
import org.bootfi.android.model.ProvisionStageState
import org.bootfi.android.model.ProvisionStepStatus
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CloudflareAutoDeploySheet(
    state: MainUiState,
    isUpdateMode: Boolean = false,
    onStartDeploy: (
        cfApiToken: String,
        scriptName: String,
        proxyIpFallback: String?,
        createKvForSync: Boolean,
        roles: PersonalWorkerRoles?,
        selectedAccountId: String?,
        desiredSubdomain: String?,
        isUpdateMode: Boolean,
    ) -> Unit,
    onCancelDeploy: () -> Unit,
    onOpenWorkerSettings: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val deploy: CloudflareAutoDeployUiState = state.personalWorker.autoDeploy
    val pwCfg = state.personalWorker.config
    val effectiveUpdate = isUpdateMode || deploy.isUpdateMode

    var apiToken by remember { mutableStateOf("") }
    var showToken by remember { mutableStateOf(false) }
    var scriptName by remember(pwCfg.managedScriptName) {
        mutableStateOf(
            pwCfg.managedScriptName?.takeIf { it.isNotBlank() }
                ?: CloudflareApiProvisioner.generateNeutralScriptName(),
        )
    }
    var proxyIp by remember(pwCfg.proxyIpFallback) { mutableStateOf(pwCfg.proxyIpFallback.orEmpty()) }
    var createKv by remember { mutableStateOf(true) }
    var chosenAccountId by remember(deploy.selectedAccountId) { mutableStateOf(deploy.selectedAccountId) }
    var desiredSubdomain by remember { mutableStateOf("") }

    var enableRelay by remember { mutableStateOf(false) }
    var relayRiskAccepted by remember { mutableStateOf(false) }
    var enableTg by remember { mutableStateOf(pwCfg.roles.enableTelegramWs) }
    var enableDoh by remember { mutableStateOf(pwCfg.roles.enablePrivateDoh) }
    var enableTelemetry by remember { mutableStateOf(pwCfg.roles.enableTelemetryAndPriors) }
    var enableUpdates by remember { mutableStateOf(pwCfg.roles.enableUpdateMirror) }
    var enableSocialAi by remember { mutableStateOf(pwCfg.roles.autoEnableSocialAndAiPacks) }

    // Wipe API token from UI memory as soon as deployment finishes successfully.
    LaunchedEffect(deploy.deployedUrl) {
        if (deploy.deployedUrl != null) {
            apiToken = ""
            showToken = false
        }
    }

    val doneCount = deploy.completedStageCount()
    val totalStages = deploy.stages.size.coerceAtLeast(7)
    val progressFraction = if (deploy.deployedUrl != null) 1f else doneCount.toFloat() / totalStages.toFloat()

    val statusBadgeText = when {
        deploy.deployedUrl != null -> stringResource(R.string.cf_auto_badge_ready)
        deploy.inProgress -> stringResource(R.string.cf_auto_badge_running)
        deploy.availableAccounts.isNotEmpty() || deploy.needsSubdomain -> stringResource(R.string.cf_auto_badge_input)
        deploy.failedStage != null -> stringResource(R.string.cf_auto_badge_error)
        else -> stringResource(R.string.cf_auto_badge_idle)
    }
    val statusTone = when {
        deploy.deployedUrl != null -> SemanticTone.PROTECTED
        deploy.inProgress -> SemanticTone.DIRECT
        deploy.availableAccounts.isNotEmpty() || deploy.needsSubdomain -> SemanticTone.WARNING
        deploy.failedStage != null -> SemanticTone.BLOCKED
        else -> SemanticTone.NEUTRAL
    }

    fun buildRolesIfNeeded(): PersonalWorkerRoles? = if (effectiveUpdate) {
        null
    } else {
        PersonalWorkerRoles(
            enableTrafficRelay = enableRelay && relayRiskAccepted,
            autoEnableSocialAndAiPacks = enableSocialAi && enableRelay && relayRiskAccepted,
            enableTelegramWs = enableTg,
            enablePrivateDoh = enableDoh,
            enableTelemetryAndPriors = enableTelemetry,
            enableUpdateMirror = enableUpdates,
            enableDiagBeacon = true,
        )
    }

    ModalBottomSheet(
        onDismissRequest = {
            apiToken = ""
            if (!deploy.inProgress) onDismiss() else {
                onCancelDeploy()
                onDismiss()
            }
        },
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        scrimColor = colors.scrim,
        containerColor = colors.surfaceLow,
        contentColor = colors.fg,
    ) {
        BootfiSheetHeader(
            title = stringResource(if (effectiveUpdate) R.string.cf_auto_update_title else R.string.cf_auto_title),
            onDismiss = {
                apiToken = ""
                if (deploy.inProgress) onCancelDeploy()
                onDismiss()
            },
        )
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 1. Hero progress card
            BootfiCard(
                kicker = stringResource(R.string.cf_auto_kicker),
                title = stringResource(if (effectiveUpdate) R.string.cf_auto_update_subtitle else R.string.cf_auto_subtitle),
                trailing = {
                    InlineStatusTag(text = statusBadgeText, tone = statusTone, showDot = true)
                },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.cf_auto_progress_fmt, doneCount, totalStages),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                    Text(
                        text = "${(progressFraction * 100f).toInt()}%",
                        style = BootfiMonoStyle,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.fg,
                    )
                }
                QuietProgressBar(
                    progress = progressFraction,
                    tone = statusTone,
                    reducedMotion = state.dev.reducedMotion,
                    slowMotion = state.dev.slowMotion,
                )
            }

            // 2. Completion summary card (shown after successful deploy/update)
            if (deploy.deployedUrl != null) {
                BootfiCard(
                    kicker = stringResource(R.string.cf_auto_done_kicker),
                    title = deploy.deployedUrl.removePrefix("https://"),
                ) {
                    QuietAlertStrip(
                        title = stringResource(if (effectiveUpdate) R.string.cf_auto_updated_toast else R.string.cf_auto_done_toast),
                        body = buildString {
                            append(deploy.deployedUrl)
                            deploy.deployedEdgeSummary?.let {
                                append("\n")
                                append(it)
                            }
                            if (deploy.tokenClearedFromMemory) {
                                append("\n")
                                append(stringResource(R.string.cf_auto_token_wiped_note))
                            }
                        },
                        tone = SemanticTone.PROTECTED,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        InlineStatusTag("DO", SemanticTone.PROTECTED, mono = true)
                        InlineStatusTag(
                            text = if (deploy.kvCreated) "KV ✓" else "KV —",
                            tone = if (deploy.kvCreated) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            mono = true,
                        )
                        if (deploy.deployedDiagOk == true) {
                            InlineStatusTag("20 KB ✓", SemanticTone.PROTECTED, mono = true)
                        } else if (deploy.deployedDiagThrottle16k) {
                            InlineStatusTag("16 KB !", SemanticTone.WARNING, mono = true)
                        }
                    }
                    Button(
                        onClick = {
                            onDismiss()
                            onOpenWorkerSettings()
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Icon(Icons.Outlined.Settings, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.cf_auto_open_settings_btn))
                    }
                }
            } else {
                // 3. Token & Options Card
                BootfiCard(title = stringResource(R.string.cf_auto_step_auth_title)) {
                    BootfiTonalButton(
                        text = stringResource(R.string.cf_auto_open_token_url_btn),
                        icon = Icons.Outlined.OpenInNew,
                        enabled = !deploy.inProgress,
                        onClick = {
                            safeStartActivity(
                                context,
                                Intent(Intent.ACTION_VIEW, Uri.parse(CloudflareApiProvisioner.buildPrefilledTokenUrl())),
                            )
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 46.dp),
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        InlineStatusTag("Account: Read", SemanticTone.DIRECT, mono = true, showDot = false)
                        InlineStatusTag("Workers: Edit", SemanticTone.DIRECT, mono = true, showDot = false)
                        InlineStatusTag("KV: Edit", SemanticTone.DIRECT, mono = true, showDot = false)
                    }
                    Text(
                        text = stringResource(R.string.cf_auto_zero_retention_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    BootfiTextField(
                        value = apiToken,
                        onValueChange = { apiToken = it },
                        label = stringResource(R.string.cf_auto_token_field_label),
                        placeholder = "cf_api_token…",
                        textStyle = BootfiMonoStyle,
                        enabled = !deploy.inProgress,
                        visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(
                                    enabled = !deploy.inProgress,
                                    onClick = {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        val pasted = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                        if (pasted.isNotEmpty()) apiToken = pasted
                                    },
                                ) {
                                    Icon(Icons.Outlined.ContentPaste, contentDescription = stringResource(R.string.cf_auto_paste_cd))
                                }
                                IconButton(onClick = { showToken = !showToken }) {
                                    Icon(
                                        if (showToken) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = stringResource(if (showToken) R.string.action_hide_secret else R.string.action_show_secret),
                                    )
                                }
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        BootfiTextField(
                            value = scriptName,
                            onValueChange = { scriptName = it.lowercase() },
                            label = stringResource(R.string.cf_auto_script_name_label),
                            textStyle = BootfiMonoStyle,
                            enabled = !deploy.inProgress,
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        BootfiTextField(
                            value = proxyIp,
                            onValueChange = { proxyIp = it },
                            label = stringResource(R.string.pw_proxyip_label),
                            placeholder = "host:443",
                            textStyle = BootfiMonoStyle,
                            enabled = !deploy.inProgress,
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    QuietSwitchRow(
                        title = stringResource(R.string.cf_auto_create_kv_title),
                        subtitle = stringResource(R.string.cf_auto_create_kv_sub),
                        checked = createKv,
                        onCheckedChange = { if (!deploy.inProgress) createKv = it },
                        showDivider = !effectiveUpdate,
                    )
                    if (!effectiveUpdate) {
                        QuietAlertStrip(
                            title = stringResource(R.string.cf_clean_mode_title),
                            body = stringResource(R.string.cf_clean_mode_sub),
                            tone = SemanticTone.PROTECTED,
                        )
                        QuietAlertStrip(
                            title = stringResource(R.string.cf_abuse_warn_title),
                            body = stringResource(R.string.cf_abuse_warn_body),
                            tone = SemanticTone.WARNING,
                        )
                        Text(
                            text = stringResource(R.string.cf_auto_starter_roles_label),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.fgMuted,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            QuietChip("Telegram WS", enableTg, enabled = !deploy.inProgress) { enableTg = !enableTg }
                            QuietChip("DoH", enableDoh, enabled = !deploy.inProgress) { enableDoh = !enableDoh }
                            QuietChip(stringResource(R.string.cf_auto_chip_priors), enableTelemetry, enabled = !deploy.inProgress) { enableTelemetry = !enableTelemetry }
                            QuietChip(stringResource(R.string.cf_auto_chip_updates), enableUpdates, enabled = !deploy.inProgress) { enableUpdates = !enableUpdates }
                            QuietChip(stringResource(R.string.cf_auto_chip_relay), enableRelay, enabled = !deploy.inProgress) {
                                enableRelay = !enableRelay
                                if (!enableRelay) relayRiskAccepted = false
                            }
                            if (enableRelay && relayRiskAccepted) {
                                QuietChip(stringResource(R.string.cf_auto_chip_social_ai), enableSocialAi, enabled = !deploy.inProgress) { enableSocialAi = !enableSocialAi }
                            }
                        }
                        if (enableRelay) {
                            QuietSwitchRow(
                                title = stringResource(R.string.cf_enable_relay_risk_toggle),
                                subtitle = stringResource(R.string.cf_enable_relay_ack_checkbox),
                                checked = relayRiskAccepted,
                                onCheckedChange = { if (!deploy.inProgress) relayRiskAccepted = it },
                                showDivider = false,
                            )
                        }
                    }

                    // Dynamic prompt: multiple accounts
                    if (deploy.availableAccounts.isNotEmpty() && !deploy.inProgress) {
                        QuietAlertStrip(
                            title = stringResource(R.string.cf_auto_pick_account_title),
                            body = stringResource(R.string.cf_auto_pick_account_body),
                            tone = SemanticTone.WARNING,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            deploy.availableAccounts.forEach { acc ->
                                QuietChip(acc.name, chosenAccountId == acc.id) { chosenAccountId = acc.id }
                            }
                        }
                    }

                    // Dynamic prompt: missing workers.dev subdomain
                    if (deploy.needsSubdomain && !deploy.inProgress) {
                        QuietAlertStrip(
                            title = stringResource(R.string.cf_auto_subdomain_title),
                            body = stringResource(R.string.cf_auto_subdomain_body),
                            tone = SemanticTone.WARNING,
                        )
                        BootfiTextField(
                            value = desiredSubdomain,
                            onValueChange = { desiredSubdomain = it.lowercase() },
                            label = "workers.dev subdomain",
                            placeholder = "my-bootfi-edge",
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    if (deploy.inProgress) {
                        BootfiDangerOutlineButton(
                            text = stringResource(R.string.action_cancel),
                            icon = Icons.Outlined.Close,
                            onClick = onCancelDeploy,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        )
                    } else {
                        val canSubmit = apiToken.trim().isNotEmpty() &&
                            CloudflareApiProvisioner.isValidScriptName(scriptName) &&
                            (!deploy.needsSubdomain || CloudflareApiProvisioner.isValidSubdomain(desiredSubdomain))
                        val primaryLabel = when {
                            deploy.needsSubdomain -> stringResource(R.string.cf_auto_btn_create_subdomain)
                            deploy.availableAccounts.isNotEmpty() -> stringResource(R.string.cf_auto_btn_continue)
                            effectiveUpdate -> stringResource(R.string.cf_auto_btn_update)
                            else -> stringResource(R.string.cf_auto_btn_deploy)
                        }
                        Button(
                            onClick = {
                                onStartDeploy(
                                    apiToken,
                                    scriptName,
                                    proxyIp.trim().ifBlank { null },
                                    createKv,
                                    buildRolesIfNeeded(),
                                    chosenAccountId,
                                    if (deploy.needsSubdomain) desiredSubdomain.trim() else null,
                                    effectiveUpdate,
                                )
                            },
                            enabled = canSubmit,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        ) {
                            Icon(Icons.Outlined.Bolt, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(primaryLabel)
                        }
                    }

                    BootfiGhostButton(
                        text = stringResource(R.string.cf_auto_github_button_fallback),
                        icon = Icons.Outlined.OpenInNew,
                        onClick = {
                            safeStartActivity(
                                context,
                                Intent(Intent.ACTION_VIEW, Uri.parse(CloudflareApiProvisioner.DEPLOY_TO_CLOUDFLARE_URL)),
                            )
                        },
                        compact = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            // 4. Error banner with Retry
            deploy.errorMessage?.let { err ->
                QuietAlertStrip(
                    title = stringResource(R.string.cf_auto_error_title),
                    body = err,
                    tone = SemanticTone.BLOCKED,
                    actionLabel = if (!deploy.inProgress && apiToken.trim().isNotEmpty()) stringResource(R.string.cf_auto_btn_retry) else null,
                    onAction = {
                        onStartDeploy(
                            apiToken,
                            scriptName,
                            proxyIp.trim().ifBlank { null },
                            createKv,
                            buildRolesIfNeeded(),
                            chosenAccountId,
                            if (deploy.needsSubdomain) desiredSubdomain.trim() else null,
                            effectiveUpdate,
                        )
                    },
                )
            }

            // 5. Live 7-Stage Vertical Stepper Timeline Card
            BootfiCard(title = stringResource(R.string.cf_auto_stages_title)) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    deploy.stages.forEachIndexed { idx, st ->
                        ProvisionTimelineRow(
                            state = st,
                            isLast = idx == deploy.stages.lastIndex,
                            reducedMotion = state.dev.reducedMotion,
                        )
                    }
                }
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}

@Composable
private fun ProvisionTimelineRow(
    state: ProvisionStageState,
    isLast: Boolean,
    reducedMotion: Boolean,
) {
    val colors = LocalBootfiColors.current
    val circleBg = when (state.status) {
        ProvisionStepStatus.DONE -> colors.okFg
        ProvisionStepStatus.RUNNING -> colors.accentSoft
        ProvisionStepStatus.WAITING_INPUT -> colors.warnBg
        ProvisionStepStatus.FAILED -> colors.errFg
        ProvisionStepStatus.SKIPPED -> colors.surfaceHigh
        ProvisionStepStatus.PENDING -> colors.surfaceContainer
    }
    val circleBorder = when (state.status) {
        ProvisionStepStatus.DONE -> colors.okFg
        ProvisionStepStatus.RUNNING -> colors.accent
        ProvisionStepStatus.WAITING_INPUT -> colors.warnFg
        ProvisionStepStatus.FAILED -> colors.errFg
        ProvisionStepStatus.SKIPPED, ProvisionStepStatus.PENDING -> colors.border
    }
    val railColor = when (state.status) {
        ProvisionStepStatus.DONE -> colors.okFg.copy(alpha = 0.7f)
        ProvisionStepStatus.RUNNING -> colors.accent.copy(alpha = 0.5f)
        ProvisionStepStatus.FAILED -> colors.errFg.copy(alpha = 0.6f)
        else -> colors.border
    }
    val contentFg = if (state.status == ProvisionStepStatus.PENDING) colors.fgMuted else colors.fg
    val titleRes = when (state.stage) {
        CloudflareProvisionStage.VERIFY_TOKEN -> R.string.cf_auto_stage_1_title
        CloudflareProvisionStage.CHECK_SUBDOMAIN -> R.string.cf_auto_stage_2_title
        CloudflareProvisionStage.ENSURE_KV -> R.string.cf_auto_stage_3_title
        CloudflareProvisionStage.UPLOAD_WORKER -> R.string.cf_auto_stage_4_title
        CloudflareProvisionStage.SET_SECRET -> R.string.cf_auto_stage_5_title
        CloudflareProvisionStage.ENABLE_ROUTE -> R.string.cf_auto_stage_6_title
        CloudflareProvisionStage.VERIFY_EDGE -> R.string.cf_auto_stage_7_title
    }
    val subtitleRes = when (state.stage) {
        CloudflareProvisionStage.VERIFY_TOKEN -> R.string.cf_auto_stage_1_sub
        CloudflareProvisionStage.CHECK_SUBDOMAIN -> R.string.cf_auto_stage_2_sub
        CloudflareProvisionStage.ENSURE_KV -> R.string.cf_auto_stage_3_sub
        CloudflareProvisionStage.UPLOAD_WORKER -> R.string.cf_auto_stage_4_sub
        CloudflareProvisionStage.SET_SECRET -> R.string.cf_auto_stage_5_sub
        CloudflareProvisionStage.ENABLE_ROUTE -> R.string.cf_auto_stage_6_sub
        CloudflareProvisionStage.VERIFY_EDGE -> R.string.cf_auto_stage_7_sub
    }
    val contrastOnSolid = if (colors.isDark) Color(0xFF101218) else Color(0xFFFFFFFF)

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(
            modifier = Modifier.width(28.dp).fillMaxHeight(),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(circleBg)
                    .border(colors.borderWidth, circleBorder, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                when (state.status) {
                    ProvisionStepStatus.RUNNING -> QuietSpinner(color = colors.accentFg, reducedMotion = reducedMotion)
                    ProvisionStepStatus.DONE -> Icon(Icons.Outlined.Check, contentDescription = null, tint = contrastOnSolid, modifier = Modifier.size(16.dp))
                    ProvisionStepStatus.FAILED -> Icon(Icons.Outlined.Close, contentDescription = null, tint = contrastOnSolid, modifier = Modifier.size(16.dp))
                    ProvisionStepStatus.WAITING_INPUT -> Text("!", style = BootfiMonoStyle, fontWeight = FontWeight.Bold, color = colors.warnFg)
                    ProvisionStepStatus.SKIPPED -> Text("—", style = BootfiMonoStyle, color = colors.fgMuted)
                    ProvisionStepStatus.PENDING -> Text("${state.stage.stepNumber}", style = BootfiMonoStyle, color = colors.fgMuted)
                }
            }
            if (!isLast) {
                Box(
                    modifier = Modifier
                        .width(2.dp)
                        .weight(1f)
                        .heightIn(min = 18.dp)
                        .background(railColor),
                )
            }
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .padding(bottom = if (isLast) 2.dp else 14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(titleRes),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = if (state.status == ProvisionStepStatus.RUNNING) FontWeight.Bold else FontWeight.SemiBold,
                    color = contentFg,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(end = 8.dp),
                )
                state.durationMs?.takeIf { it > 0L }?.let { ms ->
                    Text(
                        text = if (ms >= 1000L) "${"%.1f".format(ms / 1000.0)}s" else "${ms}ms",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
            }
            Text(
                text = state.detail?.takeIf { it.isNotBlank() } ?: stringResource(subtitleRes),
                style = if (!state.detail.isNullOrBlank()) BootfiMonoStyle else MaterialTheme.typography.bodySmall,
                color = when (state.status) {
                    ProvisionStepStatus.FAILED -> colors.errFg
                    ProvisionStepStatus.DONE -> colors.okFg
                    ProvisionStepStatus.WAITING_INPUT -> colors.warnFg
                    else -> colors.fgMuted
                },
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
