package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.model.ProfileLoadResult
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.components.BootfiCompactCard
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiExpressiveLoader
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.LoaderVisualMode
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
fun RecoveryScreen(
    loadResult: ProfileLoadResult,
    isLockdownEnabled: Boolean,
    onRetryLoad: () -> Unit,
    onRestoreCandidate: (ProfileConfig) -> Unit,
    onCreateFresh: () -> Unit,
    onLeaveVpnOff: () -> Unit,
    reducedMotion: Boolean = false,
    slowMotion: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = LocalBootfiColors.current
    val isRussian = isRussianLocale()

    val title = when (loadResult) {
        is ProfileLoadResult.StorageUnavailable -> stringResource(R.string.recovery_title_locked)
        is ProfileLoadResult.UnsupportedVersion -> stringResource(R.string.recovery_title_unsupported)
        else -> stringResource(R.string.recovery_title)
    }

    val bodyText = when (loadResult) {
        is ProfileLoadResult.StorageUnavailable -> stringResource(R.string.recovery_locked_body)
        is ProfileLoadResult.UnsupportedVersion -> stringResource(
            R.string.recovery_unsupported_body_fmt,
            loadResult.foundVersion,
            loadResult.supportedVersion,
        )
        else -> stringResource(R.string.recovery_corrupt_body)
    }

    val statusBadge = when (loadResult) {
        is ProfileLoadResult.StorageUnavailable -> "StorageLocked"
        is ProfileLoadResult.UnsupportedVersion -> "UnsupportedVer"
        else -> "NeedsRecovery"
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(colors.bg)
            .statusBarsPadding()
            .navigationBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 24.dp),
        contentAlignment = Alignment.TopCenter,
    ) {
        BootfiElevatedCard(
            radius = 28.dp,
            contentPadding = 20.dp,
            modifier = Modifier.widthIn(max = 520.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                BootfiLogo(size = 38.dp, tint = colors.errFg)
                InlineStatusTag(
                    text = statusBadge,
                    tone = SemanticTone.BLOCKED,
                    mono = true,
                )
            }

            BootfiExpressiveLoader(
                mode = LoaderVisualMode.RECOVERING,
                progressPct = -1,
                label = if (isRussian) "Восстановление" else "Recovery",
                reducedMotion = reducedMotion,
                slowMotion = slowMotion,
                modifier = Modifier.fillMaxWidth().height(158.dp),
            )

            Text(
                text = title,
                style = MaterialTheme.typography.headlineSmall,
                color = colors.fg,
            )

            QuietAlertStrip(
                title = stringResource(R.string.recovery_vpn_stopped),
                body = if (isLockdownEnabled) {
                    "$bodyText\n${stringResource(R.string.recovery_lockdown_note)}"
                } else {
                    bodyText
                },
                tone = SemanticTone.BLOCKED,
            )

            // 2 integrity / checksum status rows
            BootfiCompactCard(contentPadding = 10.dp) {
                val backupAvailable = loadResult is ProfileLoadResult.NeedsRecovery && loadResult.candidateCopy != null
                val primaryDetail = when (loadResult) {
                    is ProfileLoadResult.StorageUnavailable -> if (isRussian) "Keystore заблокирован" else "Keystore locked"
                    is ProfileLoadResult.UnsupportedVersion -> "v${loadResult.foundVersion} > v${loadResult.supportedVersion}"
                    else -> if (isRussian) "ошибка контрольной суммы" else "checksum mismatch"
                }
                QuietRow(
                    title = if (isRussian) "Основной профиль" else "Primary profile",
                    subtitle = primaryDetail,
                    monoSubtitle = true,
                    trailing = { InlineStatusTag("ERR", SemanticTone.BLOCKED, mono = true) },
                )
                QuietRow(
                    title = if (isRussian) "Резервная копия" else "Backup copy",
                    subtitle = if (backupAvailable) {
                        if (isRussian) "SHA-256 подтверждён" else "SHA-256 verified"
                    } else {
                        if (isRussian) "недоступна" else "unavailable"
                    },
                    monoSubtitle = true,
                    showDivider = false,
                    trailing = {
                        InlineStatusTag(
                            text = if (backupAvailable) "OK" else "NONE",
                            tone = if (backupAvailable) SemanticTone.PROTECTED else SemanticTone.WARNING,
                            mono = true,
                        )
                    },
                )
            }

            if (loadResult is ProfileLoadResult.NeedsRecovery && loadResult.candidateCopy != null) {
                val cand = loadResult.candidateCopy
                val unknownLabel = stringResource(R.string.recovery_unknown)
                val dnsLabel = when (cand.dns) {
                    DnsConfig.SystemTunnel -> "SystemTunnel"
                    is DnsConfig.DoH -> "DoH"
                    is DnsConfig.DoT -> "DoT"
                    is DnsConfig.PlainUdp -> "PlainUDP"
                }
                val scopeLabel = when (val s = cand.scope) {
                    ScopeConfig.AllApps -> "AllApps"
                    is ScopeConfig.AllowList -> "AllowList (${s.packages.size})"
                    is ScopeConfig.DenyList -> "DenyList (${s.packages.size})"
                }

                QuietSectionHeader(title = cand.name)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(colors.surfaceContainer)
                        .border(colors.borderWidth, colors.border, RoundedCornerShape(12.dp))
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("", modifier = Modifier.weight(1f))
                        Text(
                            text = stringResource(R.string.recovery_col_yours),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.fgMuted,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = stringResource(R.string.recovery_col_copy),
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.fg,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                    ComparisonRow("Kill Switch", unknownLabel, cand.killSwitch.name)
                    ComparisonRow("LAN", unknownLabel, cand.lanPolicy.name)
                    ComparisonRow("DNS", unknownLabel, dnsLabel)
                    ComparisonRow("Scope", unknownLabel, scopeLabel)
                    ComparisonRow("IPv6", unknownLabel, cand.allowIpv6.toString())
                }

                // Side-by-side Restore / Fresh buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = { onRestoreCandidate(cand) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.recovery_restore_copy)) }
                    OutlinedButton(
                        onClick = onCreateFresh,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) { Text(stringResource(R.string.recovery_create_fresh), color = colors.fg) }
                }
            } else {
                OutlinedButton(
                    onClick = onCreateFresh,
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) { Text(stringResource(R.string.recovery_create_fresh), color = colors.fg) }
            }

            if (loadResult is ProfileLoadResult.NeedsRecovery && loadResult.availableSavedProfiles.size > 1) {
                QuietSectionHeader(title = stringResource(R.string.recovery_choose_other), showTopDivider = true)
                val otherProfiles = loadResult.availableSavedProfiles
                    .filter { it.profileId != loadResult.candidateCopy?.profileId }
                    .take(5)
                otherProfiles.forEachIndexed { idx, other ->
                    QuietRow(
                        title = other.name,
                        subtitle = "r${other.revision} · ${other.killSwitch.name}",
                        monoSubtitle = true,
                        showDivider = idx < otherProfiles.lastIndex,
                        onClick = { onRestoreCandidate(other) },
                    )
                }
            }

            OutlinedButton(
                onClick = onRetryLoad,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(colors.borderWidth, colors.borderStrong),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.action_retry), color = colors.fg) }

            TextButton(
                onClick = onLeaveVpnOff,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.recovery_leave_off), color = colors.fgMuted) }
        }
    }
}

@Composable
private fun ComparisonRow(
    label: String,
    yours: String,
    candidate: String,
) {
    val colors = LocalBootfiColors.current
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = colors.fgMuted, modifier = Modifier.weight(1f))
        Text(yours, style = BootfiMonoStyle, color = colors.fgMuted, modifier = Modifier.weight(1f))
        Text(candidate, style = BootfiMonoStyle, color = colors.fg, modifier = Modifier.weight(1f))
    }
}
