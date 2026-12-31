package org.bootfi.android.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.BootfiProjectInfo
import org.bootfi.android.data.ReleaseNotesFormatter
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietProgressBar
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSpinner
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun UpdatesSubSection(
    state: MainUiState,
    onVersionTapped: () -> Unit,
    onOpenAppearance: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadInstallUpdate: () -> Unit,
    onOpenUpdateModal: () -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onCancelUpdate: () -> Unit,
    onRefreshRecentReleases: () -> Unit = {},
    onOpenPersonalWorkerSettings: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()
    var expandedTag by remember(state.recentReleases) {
        mutableStateOf(state.recentReleases.firstOrNull()?.tag)
    }
    val statusText = when (state.updateStatus) {
        UpdateStatus.NOT_CHECKED -> stringResource(R.string.upd_status_not_checked)
        UpdateStatus.CHECKING -> stringResource(R.string.upd_status_checking)
        UpdateStatus.UP_TO_DATE -> stringResource(R.string.upd_status_up_to_date)
        UpdateStatus.AVAILABLE -> stringResource(R.string.upd_status_available)
        UpdateStatus.DOWNLOADING -> stringResource(R.string.upd_status_downloading)
        UpdateStatus.VERIFYING -> stringResource(R.string.upd_status_verifying)
        UpdateStatus.READY_TO_INSTALL -> stringResource(R.string.upd_status_ready_install)
        UpdateStatus.CANCELLED -> stringResource(R.string.upd_status_cancelled)
        UpdateStatus.FAILED -> stringResource(R.string.upd_status_failed)
    }
    val statusTone = when (state.updateStatus) {
        UpdateStatus.UP_TO_DATE,
        UpdateStatus.AVAILABLE,
        UpdateStatus.READY_TO_INSTALL,
        -> SemanticTone.PROTECTED
        UpdateStatus.FAILED -> SemanticTone.BLOCKED
        UpdateStatus.CHECKING,
        UpdateStatus.DOWNLOADING,
        UpdateStatus.VERIFYING,
        UpdateStatus.CANCELLED,
        UpdateStatus.NOT_CHECKED,
        -> SemanticTone.NEUTRAL
    }
    val lastCheckText = remember(state.privacyConsents.lastAutoUpdateCheckMs) {
        state.privacyConsents.lastAutoUpdateCheckMs?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
        }
    } ?: stringResource(R.string.privacy_last_unknown)

    BootfiElevatedCard(radius = 24.dp, contentPadding = 16.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = stringResource(R.string.adv_updates_title),
                style = MaterialTheme.typography.titleMedium,
                color = colors.fg,
            )
            InlineStatusTag(
                text = if (state.dev.devModeEnabled) "DEV ON" else "${state.versionTapCount}/7",
                tone = if (state.dev.devModeEnabled) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                mono = true,
            )
        }
        if (state.updateDownloading || state.updateStatus == UpdateStatus.VERIFYING) {
            QuietProgressBar(
                progress = state.updateProgress?.fraction ?: 0f,
                tone = if (state.updateStatus == UpdateStatus.VERIFYING) SemanticTone.CYAN else SemanticTone.DIRECT,
                reducedMotion = state.dev.reducedMotion,
                slowMotion = state.dev.slowMotion,
            )
        } else if (state.updateCachedApkReady && !state.updateCachedSha256.isNullOrBlank()) {
            InlineStatusTag(
                text = "SHA-256 ✓ ${state.updateCachedSha256.take(12)}…",
                tone = SemanticTone.PROTECTED,
                mono = true,
            )
        }
        QuietRow(
            title = stringResource(R.string.adv_current_version, BuildConfig.VERSION_NAME, BuildConfig.GITHUB_REPO),
            subtitle = stringResource(R.string.version_tap_hint),
            onClick = onVersionTapped,
            trailing = { Text("v${BuildConfig.VERSION_NAME}", style = BootfiMonoStyle, color = colors.fgMuted) },
        )
        QuietSwitchRow(
            title = stringResource(R.string.adv_auto_check_updates),
            checked = state.autoCheckUpdates,
            onCheckedChange = onSetAutoCheckUpdates,
            showDivider = true,
        )
        QuietRow(
            title = stringResource(R.string.pw_mirror_row_title),
            subtitle = if (state.personalWorker.config.isConfigured() && state.personalWorker.config.roles.enableUpdateMirror) {
                state.personalWorker.config.baseUrl.removePrefix("https://")
            } else {
                stringResource(R.string.pw_mirror_row_off)
            },
            monoSubtitle = state.personalWorker.config.isConfigured() && state.personalWorker.config.roles.enableUpdateMirror,
            showDivider = false,
            onClick = onOpenPersonalWorkerSettings,
            trailing = {
                InlineStatusTag(
                    text = if (state.personalWorker.config.isConfigured() && state.personalWorker.config.roles.enableUpdateMirror) "ON" else "OFF",
                    tone = if (state.personalWorker.config.isConfigured() && state.personalWorker.config.roles.enableUpdateMirror) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                    mono = true,
                )
            },
        )
    }

    QuietAlertStrip(
        title = "${stringResource(R.string.upd_status_prefix)}: $statusText",
        body = "${stringResource(R.string.privacy_last_observed_fmt, lastCheckText)}\n${stringResource(R.string.upd_security_note)}",
        tone = statusTone,
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = onCheckUpdates,
            enabled = !state.updateChecking && !state.updateDownloading,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
        ) {
            if (state.updateChecking) {
                QuietSpinner(color = colors.onAccent, reducedMotion = state.dev.reducedMotion)
                Spacer(Modifier.width(6.dp))
            }
            Text(if (state.updateChecking) stringResource(R.string.probing) else stringResource(R.string.action_check_updates))
        }
        if (state.updateChecking || state.updateDownloading) {
            OutlinedButton(
                onClick = onCancelUpdate,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.upd_action_cancel), color = colors.fg)
            }
        } else {
            val releaseUrl = state.updateInfo?.htmlUrl ?: "https://github.com/${BuildConfig.GITHUB_REPO}/releases"
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(releaseUrl))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(stringResource(R.string.action_open_release), color = colors.fg)
            }
        }
    }

    state.updateInfo?.let { info ->
        if (info.isUpdateAvailable) {
            val prog = state.updateProgress
            val notesPreview = remember(info.releaseNotes) {
                ReleaseNotesFormatter.formatForDisplay(info.releaseNotes, maxLines = 8).joinToString("\n")
            }
            val progressText = when {
                prog == null -> notesPreview.ifBlank { info.htmlUrl }
                prog.stage == "verify" -> stringResource(R.string.upd_verifying_sha)
                else -> stringResource(
                    R.string.upd_downloading_fmt,
                    formatBytesHuman(prog.downloadedBytes),
                    formatBytesHuman(prog.totalBytes),
                    (prog.fraction * 100f).toInt().coerceIn(0, 100),
                )
            }
            val actionLabel = when {
                state.updateDownloading -> null
                state.updateCachedApkReady -> stringResource(R.string.upd_action_install_cached_fmt, info.latestTag)
                else -> stringResource(R.string.action_download_install)
            }
            QuietAlertStrip(
                title = buildString {
                    append(stringResource(R.string.adv_update_available, info.latestTag))
                    if (state.updateCachedApkReady) {
                        append(" · ")
                        append(stringResource(R.string.upd_cached_verified_badge))
                    }
                },
                body = progressText,
                tone = SemanticTone.PROTECTED,
                actionLabel = actionLabel,
                onAction = if (state.updateDownloading) null else onDownloadInstallUpdate,
                progress = prog?.fraction,
                reducedMotion = state.dev.reducedMotion,
            )
            if (state.updateWaitingInstallPermission) {
                Text(
                    text = stringResource(R.string.upd_perm_resume_hint),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.warnFg,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(onClick = onOpenUpdateModal) {
                    Text(stringResource(R.string.upd_details_action))
                }
            }
        }
    }

    state.updateStatusMessage?.let { msg ->
        val text = when (msg) {
            "UP_TO_DATE" -> null
            "INSTALL_LAUNCHED" -> stringResource(R.string.adv_update_verified)
            "INSTALL_PERM_NEEDED" -> stringResource(R.string.adv_update_perm_needed)
            "CANCELLED" -> stringResource(R.string.upd_status_cancelled)
            else -> msg
        }
        if (!text.isNullOrBlank()) {
            Text(
                text = text,
                style = MaterialTheme.typography.labelMedium,
                color = if (state.updateStatus == UpdateStatus.FAILED) colors.errFg else colors.fgMuted,
            )
        }
    }

    QuietSectionHeader(
        title = stringResource(R.string.v2_updates_history_title),
        showTopDivider = true,
        trailing = {
            TextButton(onClick = onRefreshRecentReleases, modifier = Modifier.heightIn(min = 44.dp)) {
                Text(stringResource(R.string.v2_cal_sync_btn), color = colors.accentFg)
            }
        },
    )
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        state.recentReleases.forEach { rel ->
            val expanded = expandedTag == rel.tag
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (rel.isCurrent) colors.accentSoft else colors.surface,
                border = BorderStroke(
                    colors.borderWidth,
                    if (rel.isCurrent) colors.accentBorder else colors.border,
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { expandedTag = if (expanded) null else rel.tag },
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = rel.tag,
                                style = BootfiMonoStyle,
                                fontWeight = FontWeight.Bold,
                                color = if (rel.isCurrent) colors.accentFg else colors.fg,
                            )
                            InlineStatusTag(
                                text = rel.badge(isRussian),
                                tone = if (rel.isCurrent) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                showDot = false,
                            )
                        }
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            val chevronAngle by animateFloatAsState(
                                targetValue = if (expanded) 180f else 0f,
                                label = "release_chevron",
                            )
                            Text(rel.date, style = BootfiMonoStyle, color = colors.fgMuted)
                            Icon(
                                imageVector = Icons.Outlined.KeyboardArrowDown,
                                contentDescription = null,
                                tint = colors.fgMuted,
                                modifier = Modifier.size(18.dp).rotate(chevronAngle),
                            )
                        }
                    }
                    if (expanded) {
                        rel.notes(isRussian).forEach { line ->
                            Text(
                                text = "• $line",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                    }
                }
            }
        }
    }

    BootfiCard(title = stringResource(R.string.v2_updates_author_title)) {
        // Author row (.author-card)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(colors.borderWidth, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.AUTHOR_URL))) },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(colors.accentSoft)
                        .border(colors.borderWidth, colors.accentBorder, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = BootfiProjectInfo.AUTHOR.take(1).uppercase(),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = colors.accentFg,
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = BootfiProjectInfo.AUTHOR,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.fg,
                    )
                    Text(
                        text = if (isRussian) "Автор и разработчик BootFI" else "Author & creator of BootFI",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                }
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(18.dp))
            }
        }
        // GitHub Repo row (.author-card)
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surfaceContainer,
            border = BorderStroke(colors.borderWidth, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.REPO_URL))) },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                BootfiLogo(size = 36.dp, tint = colors.accentFg)
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = BootfiProjectInfo.REPO,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.fg,
                    )
                    Text(
                        text = "GitHub · ${BootfiProjectInfo.LICENSE}",
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(18.dp))
            }
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            InlineStatusTag("Rust Core", SemanticTone.DIRECT, mono = true, showDot = false)
            InlineStatusTag("Kotlin", SemanticTone.PROTECTED, mono = true, showDot = false)
            InlineStatusTag("Jetpack Compose", SemanticTone.CYAN, mono = true, showDot = false)
            InlineStatusTag(BootfiProjectInfo.LICENSE, SemanticTone.NEUTRAL, mono = true, showDot = false)
        }
        Text(
            text = stringResource(R.string.adv_about_guarantees),
            style = MaterialTheme.typography.bodySmall,
            color = colors.fgMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.REPO_URL))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.accentBorder),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.v2_updates_repo_btn), color = colors.accentFg)
            }
            OutlinedButton(
                onClick = { safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(BootfiProjectInfo.RELEASES_URL))) },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.weight(1f).heightIn(min = 44.dp),
            ) {
                Text(stringResource(R.string.v2_updates_releases_btn), color = colors.fg)
            }
        }
    }

    BootfiCard(title = stringResource(R.string.appearance_title), contentPadding = 10.dp) {
        QuietRow(
            title = stringResource(R.string.adv_appearance_row),
            showDivider = false,
            onClick = onOpenAppearance,
            trailing = {
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, contentDescription = null, tint = colors.fgMuted, modifier = Modifier.size(16.dp))
            },
        )
    }
}
