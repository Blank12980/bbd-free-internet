package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@Composable
fun OnboardingScreen(
    state: MainUiState,
    onSelectScope: (ScopeConfig) -> Unit,
    onSelectKillSwitch: (KillSwitchMode) -> Unit,
    onOpenConnections: () -> Unit,
    onFinishAndStart: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    var step by remember { mutableIntStateOf(0) }
    var useLocalMode by remember { mutableStateOf(true) }
    val hasExternalNode = state.profile.nodes.any { n ->
        n.enabled && n.kind !is NodeKind.Direct && n.kind !is NodeKind.LocalCompat
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        when (step) {
            0 -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    BootfiLogo(size = 80.dp, tint = colors.accentFg)
                    Text(text = "${step + 1} / 5", style = BootfiMonoStyle, color = colors.fgMuted)
                    Text(
                        text = stringResource(R.string.onb_step1_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.onb_step1_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }
                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                Column {
                    QuietRow(
                        title = "Android VpnService",
                        trailing = { Text("API 29+", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = "Android Keystore",
                        showDivider = false,
                        trailing = { Text("AES-256-GCM", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
            }
            1 -> {
                Text(text = "${step + 1} / 5", style = BootfiMonoStyle, color = colors.fgMuted)
                Text(stringResource(R.string.onb_step2_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Text(stringResource(R.string.onb_step2_body), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
                Column {
                    val options = listOf(
                        (state.profile.scope is ScopeConfig.AllApps) to (stringResource(R.string.scope_all_apps) to { onSelectScope(ScopeConfig.AllApps) }),
                        (state.profile.scope is ScopeConfig.DenyList) to (stringResource(R.string.scope_deny_list) to { onSelectScope(ScopeConfig.DenyList(emptySet())) }),
                        (state.profile.scope is ScopeConfig.AllowList) to (stringResource(R.string.scope_allow_list) to { onSelectScope(ScopeConfig.AllowList(emptySet())) }),
                    )
                    options.forEachIndexed { idx, (selected, pair) ->
                        QuietRow(
                            title = pair.first,
                            showDivider = idx < options.lastIndex,
                            onClick = pair.second,
                            trailing = {
                                if (selected) {
                                    Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                                }
                            },
                        )
                    }
                }
            }
            2 -> {
                Text(text = "${step + 1} / 5", style = BootfiMonoStyle, color = colors.fgMuted)
                Text(stringResource(R.string.onb_step3_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Text(stringResource(R.string.onb_step3_body), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
                Column {
                    QuietRow(
                        title = stringResource(R.string.onb_mode_local),
                        onClick = { useLocalMode = true },
                        trailing = {
                            if (useLocalMode) Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_mode_node),
                        showDivider = false,
                        onClick = { useLocalMode = false },
                        trailing = {
                            if (!useLocalMode) Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                        },
                    )
                }
                if (!useLocalMode || hasExternalNode) {
                    OutlinedButton(
                        onClick = onOpenConnections,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_add_node), color = colors.fg)
                    }
                }
            }
            3 -> {
                Text(text = "${step + 1} / 5", style = BootfiMonoStyle, color = colors.fgMuted)
                Text(stringResource(R.string.onb_step4_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Column {
                    KillSwitchMode.entries.forEachIndexed { idx, mode ->
                        val selected = state.profile.killSwitch == mode
                        QuietRow(
                            title = when (mode) {
                                KillSwitchMode.AUTO_DIRECT_ALLOWED -> stringResource(R.string.ks_auto)
                                KillSwitchMode.SELECTIVE -> stringResource(R.string.ks_selective)
                                KillSwitchMode.STRICT -> stringResource(R.string.ks_strict)
                            },
                            showDivider = idx < KillSwitchMode.entries.lastIndex,
                            onClick = { onSelectKillSwitch(mode) },
                            trailing = {
                                if (selected) Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                            },
                        )
                    }
                }
                if (state.profile.killSwitch == KillSwitchMode.STRICT && !hasExternalNode) {
                    QuietAlertStrip(
                        title = stringResource(R.string.onb_step4_title),
                        body = stringResource(R.string.onb_strict_need_node),
                        tone = SemanticTone.DEGRADED,
                        actionLabel = stringResource(R.string.action_add_node),
                        onAction = onOpenConnections,
                    )
                }
            }
            else -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    BootfiLogo(size = 80.dp, tint = colors.okFg)
                    Text(text = "${step + 1} / 5", style = BootfiMonoStyle, color = colors.fgMuted)
                    Text(
                        text = stringResource(R.string.onb_step5_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.onb_step5_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }
                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                Column {
                    QuietRow(
                        title = stringResource(R.string.apps_scope_title),
                        trailing = { Text(state.profile.scope::class.simpleName ?: "AllApps", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = "Kill Switch",
                        showDivider = false,
                        trailing = { Text(state.profile.killSwitch.name, style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            if (step > 0) {
                OutlinedButton(
                    onClick = { step -= 1 },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.action_back), color = colors.fg)
                }
            }
            Button(
                onClick = {
                    if (step < 4) step += 1 else onFinishAndStart()
                },
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            ) {
                Text(
                    if (step < 4) stringResource(R.string.action_next) else stringResource(R.string.action_enable_bootfi),
                )
            }
        }
    }
}
