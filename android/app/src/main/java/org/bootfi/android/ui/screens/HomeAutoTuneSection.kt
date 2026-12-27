package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.bootfi.android.R
import org.bootfi.android.model.AutoTunePhase
import org.bootfi.android.model.AutoTuneServiceBadge
import org.bootfi.android.model.BlockRootCause
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.service.AutonomousStrategyPlanner
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.AutoTuneWaveRow
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiDangerOutlineButton
import org.bootfi.android.ui.components.BootfiGhostButton
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusDot
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.components.serviceLabel
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.util.Locale

@Composable
internal fun HomeAutoTuneSection(
    onCheckService: (String, String?) -> Unit,
    state: MainUiState,
    services: List<AutoTuneServiceBadge> = emptyList(),
    onRetuneStrategiesNow: () -> Unit,
    onCancelAutoTune: () -> Unit,
    onRestoreAutonomousMode: () -> Unit,
    onNavigateNetworkSettings: () -> Unit,
    onRevertAutoTuneOverride: () -> Unit,
    onPromoteAutoTuneOverride: () -> Unit,
    onEnableCfProxyAndRetune: () -> Unit,
    onOpenAutoTuneCenter: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val auto = state.service.autoTune
    val isManual = state.strategyControlMode == StrategyControlMode.MANUAL
    val isRussian = isRussianLocale()
    val context = LocalContext.current

    val resolvedServices = services.ifEmpty {
        if (auto.services.isNotEmpty()) {
            auto.services
        } else {
            AutonomousStrategyPlanner.buildServiceBadges(
                report = state.availabilityDiagReport,
                learned = null,
                profile = state.profile,
            )
        }
    }
    val primaryCompat = state.profile.nodes
        .sortedBy { it.priority }
        .firstOrNull { it.enabled && it.kind is NodeKind.LocalCompat }
        ?.kind as? NodeKind.LocalCompat
    val retryBadge = resolvedServices.firstOrNull { it.category == auto.retryService && it.profileId == auto.retryProfile }
    val retryName = retryBadge?.let { serviceLabel(it, auto.retryRole) }
    val isProbingNow = auto.phase == AutoTunePhase.PROBING || state.availabilityDiagRunning != null || auto.pendingApply
    val deadline = auto.retryDeadlineMonoMs
    val portal = state.service.networkState.captivePortal
    val waiting = !isProbingNow && deadline != null
    val paused = auto.pauseReason in setOf("user", "reverted", "revert_failed")
    val activeWave = when {
        auto.currentStage.contains("2") -> 2
        auto.currentStage.contains("3") || auto.currentStage.contains("cf") || auto.currentStage.contains("relay") -> 3
        isProbingNow -> 1
        else -> 0
    }

    val statusTitle = when {
        isProbingNow -> if (isRussian) "Сканирование…" else "Scanning…"
        isManual -> stringResource(R.string.autotune_badge_manual)
        paused -> stringResource(R.string.tune_paused)
        waiting -> stringResource(R.string.tune_wait_retry)
        portal || auto.phase == AutoTunePhase.OFFLINE -> stringResource(R.string.autotune_badge_offline)
        auto.phase == AutoTunePhase.PARTIAL || resolvedServices.any { it.runtimeDegraded } ->
            stringResource(R.string.autotune_badge_partial)
        else -> if (isRussian) "Синхронизировано" else "Synchronized"
    }
    val progressFrac = if (isProbingNow) (auto.progressPct.coerceIn(4, 100) / 100f) else if (auto.phase == AutoTunePhase.APPLIED) 1f else 0f
    val progressTone = if (isProbingNow) SemanticTone.DIRECT else if (auto.phase == AutoTunePhase.PARTIAL) SemanticTone.WARNING else SemanticTone.PROTECTED
    val kickerMode = state.strategyControlMode.name.uppercase(Locale.ROOT)

    BootfiCard(
        kicker = if (isRussian) "АВТОПОДБОР · $kickerMode · UCB1" else "AUTOTUNE · $kickerMode · UCB1",
        title = statusTitle,
        trailing = {
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BootfiGhostButton(
                    text = stringResource(R.string.v2_autotune_center_short),
                    icon = Icons.Outlined.Tune,
                    onClick = onOpenAutoTuneCenter,
                    compact = true,
                )
                if (isProbingNow) {
                    BootfiDangerOutlineButton(
                        text = stringResource(R.string.autotune_action_stop),
                        onClick = onCancelAutoTune,
                        compact = true,
                    )
                } else if (!portal) {
                    BootfiTonalButton(
                        text = if (isRussian) "Запуск" else "Run",
                        onClick = onRetuneStrategiesNow,
                        compact = true,
                    )
                }
            }
        },
    ) {
        if (isProbingNow || paused || waiting || portal || isManual || auto.phase == AutoTunePhase.PARTIAL) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isProbingNow) {
                    QuietSpinner(color = colors.accentFg, reducedMotion = state.dev.reducedMotion)
                } else {
                    StatusDot(tone = progressTone)
                }
                Text(
                    text = when {
                        portal -> stringResource(R.string.tune_portal)
                        isProbingNow && retryName != null -> stringResource(R.string.tune_service_retry, retryName)
                        isProbingNow -> auto.currentStage.ifBlank { stringResource(R.string.tune_checking) }
                        isManual -> stringResource(R.string.autotune_phase_manual)
                        paused -> stringResource(R.string.tune_paused)
                        waiting && retryName != null -> retryName + " · " + stringResource(R.string.tune_problem)
                        waiting -> stringResource(R.string.tune_wait_retry)
                        else -> stringResource(R.string.tune_partial)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.fgMuted,
                    modifier = Modifier.weight(1f).semantics { liveRegion = LiveRegionMode.Polite },
                )
                if (isProbingNow) {
                    Text(
                        text = "${auto.progressPct.coerceIn(4, 100)}%",
                        style = BootfiMonoStyle.copy(fontSize = 11.5.sp, fontWeight = FontWeight.Bold),
                        color = colors.accentFg,
                    )
                }
            }
        }

        if (deadline != null && !isProbingNow) {
            AutoTuneRetryCountdownText(
                deadlineMonoMs = deadline,
                retryAttempt = auto.retryAttempt,
                retryLimit = auto.retryLimit,
                retryName = retryName,
                retryHttpCode = auto.retryHttpCode,
            )
        }

        AutoTuneWaveRow(
            isRunning = isProbingNow,
            activeWave = activeWave,
            isRussian = isRussian,
        )

        QuietProgressBar(
            progress = progressFrac,
            tone = progressTone,
            reducedMotion = state.dev.reducedMotion,
            modifier = Modifier.fillMaxWidth().height(6.dp),
        )

        state.activeAutoOverride?.let { ov ->
            QuietAlertStrip(
                title = stringResource(R.string.home_override_title),
                body = stringResource(R.string.home_override_body_fmt, ov.desyncMode.name.lowercase()),
                tone = SemanticTone.DIRECT,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onPromoteAutoTuneOverride,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.home_override_promote), style = MaterialTheme.typography.labelMedium)
                }
                BootfiGhostButton(
                    text = stringResource(R.string.home_override_revert),
                    onClick = onRevertAutoTuneOverride,
                    compact = true,
                )
            }
        }

        if (!isProbingNow &&
            resolvedServices.any { it.category == "telegram" && it.rootCause == BlockRootCause.PATH_IP_BLOCKED } &&
            primaryCompat?.telegramWsRelayUrl.isNullOrBlank()
        ) {
            val canOneTapCf = !state.privacyConsents.allowExternalCfProxyRelay
            QuietAlertStrip(
                title = stringResource(if (canOneTapCf) R.string.home_tg_cf_proxy_title else R.string.home_tg_ip_block_title),
                body = stringResource(if (canOneTapCf) R.string.home_tg_cf_proxy_body else R.string.home_tg_ip_block_body),
                tone = SemanticTone.WARNING,
                actionLabel = stringResource(
                    if (canOneTapCf) R.string.home_cf_proxy_enable_action else R.string.home_tg_ip_block_action,
                ),
                onAction = if (canOneTapCf) onEnableCfProxyAndRetune else onNavigateNetworkSettings,
            )
        }

        // Conditional recovery actions only (no bloated default bottom button row)
        when {
            portal -> BootfiGhostButton(
                text = stringResource(R.string.tune_sign_in),
                onClick = { safeStartActivity(context, Intent(Settings.ACTION_WIFI_SETTINGS)) },
                compact = true,
            )
            isManual -> BootfiTonalButton(
                text = stringResource(R.string.autotune_action_restore_auto),
                onClick = onRestoreAutonomousMode,
                compact = true,
            )
            waiting && auto.retryHttpCode == null -> Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                BootfiTonalButton(
                    text = stringResource(R.string.tune_try),
                    onClick = {
                        val role = auto.retryRole
                        if (role != null) onCheckService(role, auto.retryProfile)
                        else onRetuneStrategiesNow()
                    },
                    compact = true,
                )
                BootfiGhostButton(
                    text = stringResource(R.string.tune_pause),
                    onClick = onCancelAutoTune,
                    compact = true,
                )
            }
            paused -> BootfiTonalButton(
                text = stringResource(R.string.tune_resume),
                onClick = {
                    val role = auto.retryRole
                    if (role != null) onCheckService(role, auto.retryProfile)
                    else onRetuneStrategiesNow()
                },
                compact = true,
            )
        }
    }
}
