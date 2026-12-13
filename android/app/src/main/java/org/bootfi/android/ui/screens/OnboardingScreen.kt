package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.data.BootfiDefaultPresets
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.model.StrategyControlMode
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

private const val EXTERNAL_NODE_CHOICE = "external_node"

@Composable
fun OnboardingScreen(
    state: MainUiState,
    onSelectBuiltinPreset: (String) -> Unit,
    onSelectScope: (ScopeConfig) -> Unit,
    onSelectKillSwitch: (KillSwitchMode) -> Unit,
    onToggleQuad9Doh: (Boolean) -> Unit,
    onSetAutonomousStrategy: (Boolean) -> Unit,
    onOpenConnections: () -> Unit,
    onSkip: () -> Unit,
    onFinishAndStart: () -> Unit,
) {
    val colors = LocalBootfiColors.current
    val isRussian = LocalConfiguration.current.locales[0].language.equals("ru", ignoreCase = true)
    var step by remember { mutableIntStateOf(0) }
    val hasExternalNode = state.profile.nodes.any { n ->
        n.enabled && n.kind !is NodeKind.Direct && n.kind !is NodeKind.LocalCompat
    }
    var presetChoice by remember(state.profile.profileId, hasExternalNode) {
        mutableStateOf(
            when {
                hasExternalNode && BootfiDefaultPresets.findById(state.profile.profileId) == null ->
                    EXTERNAL_NODE_CHOICE
                BootfiDefaultPresets.findById(state.profile.profileId) != null ->
                    state.profile.profileId
                else -> BootfiDefaultPresets.PRESET_SERVICES_ID
            },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "0${step + 1} / 05",
                style = BootfiMonoStyle,
                color = colors.fgMuted,
            )
            if (step < 4) {
                TextButton(
                    onClick = onSkip,
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(stringResource(R.string.onb_skip), color = colors.accentFg)
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for (i in 0 until 5) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(3.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(if (i <= step) colors.accent else colors.border),
                )
            }
        }

        when (step) {
            0 -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    BootfiLogo(size = 88.dp, tint = colors.accentFg)
                    Text(
                        text = stringResource(R.string.onb_step1_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.onb_step1_manifesto),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }
                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                Column {
                    QuietRow(
                        title = stringResource(R.string.onb_pillar1_title),
                        subtitle = stringResource(R.string.onb_pillar1_sub),
                        trailing = { Text("API 29+", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar2_title),
                        subtitle = stringResource(R.string.onb_pillar2_sub),
                        trailing = { Text("0 logs", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar3_title),
                        subtitle = stringResource(R.string.onb_pillar3_sub),
                        showDivider = false,
                        trailing = { Text("AES-GCM", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
            }

            1 -> {
                Text(stringResource(R.string.onb_step2_preset_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Text(stringResource(R.string.onb_step2_preset_body), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
                val builtins = BootfiDefaultPresets.allPresets()
                Column {
                    builtins.forEach { bp ->
                        val selected = presetChoice == bp.id
                        QuietRow(
                            title = if (isRussian) bp.titleRu else bp.titleEn,
                            subtitle = if (isRussian) bp.summaryRu else bp.summaryEn,
                            onClick = {
                                presetChoice = bp.id
                                onSelectBuiltinPreset(bp.id)
                            },
                            trailing = {
                                if (selected) {
                                    Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                                }
                            },
                        )
                    }
                    QuietRow(
                        title = stringResource(R.string.onb_preset_external_title),
                        subtitle = stringResource(R.string.onb_preset_external_sub),
                        showDivider = false,
                        onClick = { presetChoice = EXTERNAL_NODE_CHOICE },
                        trailing = {
                            if (presetChoice == EXTERNAL_NODE_CHOICE) {
                                Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                            }
                        },
                    )
                }
                if (presetChoice == EXTERNAL_NODE_CHOICE || hasExternalNode) {
                    OutlinedButton(
                        onClick = onOpenConnections,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.onb_import_conf_cta), color = colors.fg)
                    }
                }
            }

            2 -> {
                Text(stringResource(R.string.onb_step2_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Text(stringResource(R.string.onb_step2_body), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
                Column {
                    val options = listOf(
                        Triple(
                            state.profile.scope is ScopeConfig.AllApps,
                            stringResource(R.string.scope_all_apps) to stringResource(R.string.onb_scope_all_sub),
                            { onSelectScope(ScopeConfig.AllApps) },
                        ),
                        Triple(
                            state.profile.scope is ScopeConfig.DenyList,
                            stringResource(R.string.scope_deny_list) to stringResource(R.string.onb_scope_deny_sub),
                            { onSelectScope(ScopeConfig.DenyList(emptySet())) },
                        ),
                        Triple(
                            state.profile.scope is ScopeConfig.AllowList,
                            stringResource(R.string.scope_allow_list) to stringResource(R.string.onb_scope_allow_sub),
                            { onSelectScope(ScopeConfig.AllowList(emptySet())) },
                        ),
                    )
                    options.forEachIndexed { idx, (selected, labels, action) ->
                        QuietRow(
                            title = labels.first,
                            subtitle = labels.second,
                            showDivider = idx < options.lastIndex,
                            onClick = action,
                            trailing = {
                                if (selected) {
                                    Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                                }
                            },
                        )
                    }
                }
            }

            3 -> {
                Text(stringResource(R.string.onb_step4_title), style = MaterialTheme.typography.headlineMedium, color = colors.fg)
                Text(stringResource(R.string.onb_step4_prot_body), style = MaterialTheme.typography.bodyMedium, color = colors.fgMuted)
                Column {
                    val ksOpts = listOf(
                        Triple(KillSwitchMode.AUTO_DIRECT_ALLOWED, stringResource(R.string.ks_auto), stringResource(R.string.onb_ks_auto_sub)),
                        Triple(KillSwitchMode.SELECTIVE, stringResource(R.string.ks_selective), stringResource(R.string.onb_ks_selective_sub)),
                        Triple(KillSwitchMode.STRICT, stringResource(R.string.ks_strict), stringResource(R.string.onb_ks_strict_sub)),
                    )
                    ksOpts.forEachIndexed { idx, (mode, title, sub) ->
                        val selected = state.profile.killSwitch == mode
                        QuietRow(
                            title = title,
                            subtitle = sub,
                            showDivider = idx < ksOpts.lastIndex,
                            onClick = { onSelectKillSwitch(mode) },
                            trailing = {
                                if (selected) {
                                    Icon(Icons.Outlined.Check, contentDescription = null, tint = colors.accentFg, modifier = Modifier.size(18.dp))
                                }
                            },
                        )
                    }
                }
                HorizontalDivider(thickness = colors.borderWidth, color = colors.border)
                val dohEnabled = state.profile.dns is DnsConfig.DoH
                QuietSwitchRow(
                    title = stringResource(R.string.onb_doh_title),
                    subtitle = stringResource(R.string.onb_doh_sub),
                    checked = dohEnabled,
                    onCheckedChange = onToggleQuad9Doh,
                    showDivider = false,
                )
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
                val chosenSpec = BootfiDefaultPresets.findById(presetChoice)
                val configHuman = when {
                    presetChoice == EXTERNAL_NODE_CHOICE -> stringResource(R.string.onb_preset_external_title)
                    chosenSpec != null -> if (isRussian) chosenSpec.titleRu else chosenSpec.titleEn
                    else -> state.profile.name
                }
                val scopeHuman = when (state.profile.scope) {
                    ScopeConfig.AllApps -> stringResource(R.string.scope_all_short)
                    is ScopeConfig.DenyList -> stringResource(R.string.scope_deny_short)
                    is ScopeConfig.AllowList -> stringResource(R.string.scope_allow_short)
                }
                val ksHuman = when (state.profile.killSwitch) {
                    KillSwitchMode.AUTO_DIRECT_ALLOWED -> stringResource(R.string.ks_auto)
                    KillSwitchMode.SELECTIVE -> stringResource(R.string.ks_selective)
                    KillSwitchMode.STRICT -> stringResource(R.string.ks_strict)
                }
                val dnsHuman = when (val d = state.profile.dns) {
                    is DnsConfig.DoH -> "Quad9 DoH"
                    is DnsConfig.DoT -> "DoT (${d.host})"
                    is DnsConfig.PlainUdp -> "UDP DNS"
                    DnsConfig.SystemTunnel -> "System"
                }

                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    BootfiLogo(size = 84.dp, tint = colors.okFg)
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
                        title = stringResource(R.string.onb_summary_config),
                        trailing = {
                            Text(
                                text = configHuman,
                                style = BootfiMonoStyle,
                                color = colors.fgMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.apps_scope_title),
                        trailing = { Text(scopeHuman, style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = "Kill Switch",
                        trailing = {
                            Text(
                                text = ksHuman,
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.fgMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_summary_dns),
                        trailing = { Text(dnsHuman, style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietSwitchRow(
                        title = stringResource(R.string.onb_autotune_toggle_title),
                        subtitle = stringResource(R.string.onb_autotune_toggle_sub),
                        checked = state.strategyControlMode == StrategyControlMode.AUTONOMOUS,
                        onCheckedChange = onSetAutonomousStrategy,
                        showDivider = false,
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
                    when (step) {
                        0 -> stringResource(R.string.onb_start_setup)
                        in 1..3 -> stringResource(R.string.action_next)
                        else -> stringResource(R.string.action_enable_bootfi)
                    },
                )
            }
        }
    }
}
