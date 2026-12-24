package org.bootfi.android.ui.components

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.InstallMobile
import androidx.compose.material.icons.outlined.SystemUpdate
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.AppUpdateInfo
import org.bootfi.android.data.ReleaseNotesFormatter
import org.bootfi.android.data.UpdateStatus
import org.bootfi.android.data.formatBytesHuman
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

/**
 * Quiet Pure modal showing an available release: version transition, APK size,
 * cached SHA-256 verification status, formatted release notes, live download/verify
 * progress bar, and Install / Download / Minimize / Cancel actions.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun UpdateAvailableDialog(
    state: MainUiState,
    info: AppUpdateInfo,
    onDownloadOrInstall: () -> Unit,
    onCancelUpdate: () -> Unit,
    onDismiss: () -> Unit,
    onOpenUpdates: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val reducedMotion = state.dev.reducedMotion
    val slowMotion = state.dev.slowMotion
    val noteLines = remember(info.releaseNotes) {
        ReleaseNotesFormatter.formatForDisplay(info.releaseNotes, maxLines = 24)
    }
    val apkSizeText = remember(info.apkAsset?.size) {
        info.apkAsset?.size?.takeIf { it > 0L }?.let(::formatBytesHuman)
    }

    val shaPrefix = remember(state.updateCachedSha256, state.updateCachedApkReady) {
        val hex = state.updateCachedSha256?.trim()?.takeIf { it.isNotEmpty() }
        when {
            hex != null -> "SHA-256: ${hex.take(12)}"
            state.updateCachedApkReady -> "SHA-256: verified"
            else -> null
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = colors.surfaceHigh,
        titleContentColor = colors.fg,
        textContentColor = colors.fg,
        shape = RoundedCornerShape(28.dp),
        modifier = if (colors.isHighContrast) {
            Modifier.border(colors.borderWidth, colors.borderStrong, RoundedCornerShape(28.dp))
        } else {
            Modifier
        },
        icon = {
            Icon(
                imageVector = if (state.updateCachedApkReady) {
                    Icons.Outlined.InstallMobile
                } else {
                    Icons.Outlined.SystemUpdate
                },
                contentDescription = null,
                tint = if (state.updateCachedApkReady) colors.okFg else colors.accentFg,
                modifier = Modifier.size(28.dp),
            )
        },
        title = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.upd_modal_title),
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.fg,
                    fontWeight = FontWeight.SemiBold,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    UpdateMetaPill(
                        text = stringResource(
                            R.string.upd_version_transition_fmt,
                            BuildConfig.VERSION_NAME,
                            info.latestTag,
                        ),
                        mono = true,
                        tone = if (state.updateCachedApkReady) {
                            SemanticTone.PROTECTED
                        } else {
                            SemanticTone.DIRECT
                        },
                    )
                    if (apkSizeText != null) {
                        UpdateMetaPill(
                            text = apkSizeText,
                            mono = true,
                            tone = SemanticTone.NEUTRAL,
                        )
                    }
                    if (shaPrefix != null) {
                        UpdateMetaPill(
                            text = shaPrefix,
                            mono = true,
                            tone = if (state.updateCachedApkReady) SemanticTone.PROTECTED else SemanticTone.DIRECT,
                            leadingIcon = if (state.updateCachedApkReady) {
                                {
                                    Icon(
                                        imageVector = Icons.Outlined.VerifiedUser,
                                        contentDescription = null,
                                        tint = colors.okFg,
                                        modifier = Modifier.size(13.dp),
                                    )
                                }
                            } else null,
                        )
                    }
                }
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 360.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (state.updateWaitingInstallPermission) {
                    QuietAlertStrip(
                        title = stringResource(R.string.upd_perm_needed_badge),
                        body = stringResource(R.string.upd_perm_resume_hint),
                        tone = SemanticTone.WARNING,
                    )
                }

                UpdateShaMatrixCanvas(
                    progress = state.updateProgress?.fraction ?: if (state.updateCachedApkReady) 1f else 0f,
                    verified = state.updateCachedApkReady,
                    verifying = state.updateStatus == UpdateStatus.VERIFYING,
                    versionLabel = info.latestTag,
                    shaHex = state.updateCachedSha256,
                    reducedMotion = reducedMotion,
                    slowMotion = slowMotion,
                    modifier = Modifier.fillMaxWidth().height(188.dp),
                )

                if (state.updateDownloading) {
                    val prog = state.updateProgress
                    val verifying = prog?.stage == "verify" || state.updateStatus == UpdateStatus.VERIFYING
                    val pct = prog?.let { (it.fraction * 100f).toInt().coerceIn(0, 100) } ?: 0
                    val label = when {
                        verifying -> stringResource(R.string.upd_verifying_sha)
                        prog != null && prog.totalBytes > 0L -> stringResource(
                            R.string.upd_downloading_fmt,
                            formatBytesHuman(prog.downloadedBytes),
                            formatBytesHuman(prog.totalBytes),
                            pct,
                        )
                        else -> state.updateStatusMessage ?: stringResource(R.string.action_download_install)
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        InlineStatusTag(
                            text = label,
                            tone = SemanticTone.DIRECT,
                            mono = prog != null && !verifying && prog.totalBytes > 0L,
                        )
                        if (verifying || prog == null || prog.totalBytes <= 0L) {
                            TopProgressHairline(
                                active = true,
                                reducedMotion = reducedMotion,
                            )
                        } else {
                            QuietProgressBar(
                                progress = prog.fraction,
                                tone = SemanticTone.DIRECT,
                                reducedMotion = reducedMotion,
                                slowMotion = slowMotion,
                            )
                        }
                    }
                } else if (state.updateStatus == UpdateStatus.FAILED && !state.updateStatusMessage.isNullOrBlank()) {
                    QuietAlertStrip(
                        title = stringResource(R.string.upd_status_failed),
                        body = state.updateStatusMessage,
                        tone = SemanticTone.BLOCKED,
                    )
                }

                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = colors.bg,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(colors.borderWidth, colors.border),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        if (noteLines.isEmpty()) {
                            Text(
                                text = stringResource(R.string.upd_notes_empty),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        } else {
                            noteLines.forEach { line ->
                                Text(
                                    text = line,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.fg,
                                )
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    if (info.htmlUrl.isNotBlank()) {
                        TextButton(
                            onClick = {
                                safeStartActivity(context, Intent(Intent.ACTION_VIEW, Uri.parse(info.htmlUrl)))
                            },
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.size(6.dp))
                            Text(stringResource(R.string.action_open_release))
                        }
                    }
                    TextButton(
                        onClick = {
                            onDismiss()
                            onOpenUpdates()
                        },
                    ) {
                        Text(stringResource(R.string.settings_hub_updates_title), color = colors.accentFg)
                    }
                }
            }
        },
        confirmButton = {
            if (state.updateDownloading) {
                OutlinedButton(
                    onClick = onCancelUpdate,
                    shape = RoundedCornerShape(99.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                ) {
                    Text(stringResource(R.string.upd_action_cancel), color = colors.fg)
                }
            } else {
                Button(
                    onClick = onDownloadOrInstall,
                    enabled = info.apkAsset != null || state.updateCachedApkReady,
                    shape = RoundedCornerShape(99.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (state.updateCachedApkReady) colors.okFg else colors.accent,
                        contentColor = if (state.updateCachedApkReady) {
                            if (colors.isDark) Color(0xFF101218) else Color(0xFFFFFFFF)
                        } else {
                            colors.onAccent
                        },
                    ),
                ) {
                    Icon(
                        imageVector = if (state.updateCachedApkReady) {
                            Icons.Outlined.InstallMobile
                        } else {
                            Icons.Outlined.Download
                        },
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.size(6.dp))
                    Text(
                        text = if (state.updateCachedApkReady) {
                            stringResource(R.string.upd_action_install_cached_fmt, info.latestTag)
                        } else {
                            stringResource(R.string.action_download_install)
                        },
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(
                    text = if (state.updateDownloading) {
                        stringResource(R.string.upd_action_minimize)
                    } else {
                        stringResource(R.string.upd_action_later)
                    },
                    color = colors.fgMuted,
                )
            }
        },
    )
}

@Composable
private fun UpdateMetaPill(
    text: String,
    mono: Boolean,
    tone: SemanticTone,
    leadingIcon: (@Composable () -> Unit)? = null,
) {
    val colors = LocalBootfiColors.current
    Surface(
        shape = RoundedCornerShape(99.dp),
        color = toneBackground(tone),
        border = BorderStroke(colors.borderWidth, toneForeground(tone).copy(alpha = 0.25f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            leadingIcon?.invoke()
            Text(
                text = text,
                style = if (mono) BootfiMonoStyle else MaterialTheme.typography.labelSmall,
                color = toneForeground(tone),
                fontWeight = FontWeight.Medium,
            )
        }
    }
}
