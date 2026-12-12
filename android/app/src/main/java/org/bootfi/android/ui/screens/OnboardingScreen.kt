package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.ScopeConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import org.bootfi.android.ui.components.WarningBanner

@Composable
fun OnboardingScreen(
    state: MainUiState,
    onSelectScope: (ScopeConfig) -> Unit,
    onSelectKillSwitch: (KillSwitchMode) -> Unit,
    onOpenConnections: () -> Unit,
    onFinishAndStart: () -> Unit,
) {
    var step by remember { mutableIntStateOf(0) }
    var useLocalMode by remember { mutableStateOf(true) }
    val hasExternalNode = state.profile.nodes.any { n ->
        n.enabled && n.kind !is NodeKind.Direct && n.kind !is NodeKind.LocalCompat
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatusBadge(text = "${step + 1} / 5", tone = SemanticTone.DIRECT)
        }

        when (step) {
            0 -> SectionCard(title = stringResource(R.string.onb_step1_title)) {
                Text(stringResource(R.string.onb_step1_body), style = MaterialTheme.typography.bodyMedium)
            }
            1 -> SectionCard(title = stringResource(R.string.onb_step2_title)) {
                Text(stringResource(R.string.onb_step2_body), style = MaterialTheme.typography.bodyMedium)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(
                        selected = state.profile.scope is ScopeConfig.AllApps,
                        onClick = { onSelectScope(ScopeConfig.AllApps) },
                    )
                    Text(stringResource(R.string.scope_all_apps))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(
                        selected = state.profile.scope is ScopeConfig.DenyList,
                        onClick = { onSelectScope(ScopeConfig.DenyList(emptySet())) },
                    )
                    Text(stringResource(R.string.scope_deny_list))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(
                        selected = state.profile.scope is ScopeConfig.AllowList,
                        onClick = { onSelectScope(ScopeConfig.AllowList(emptySet())) },
                    )
                    Text(stringResource(R.string.scope_allow_list))
                }
            }
            2 -> SectionCard(title = stringResource(R.string.onb_step3_title)) {
                Text(stringResource(R.string.onb_step3_body), style = MaterialTheme.typography.bodyMedium)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = useLocalMode, onClick = { useLocalMode = true })
                    Text(stringResource(R.string.onb_mode_local))
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = !useLocalMode, onClick = { useLocalMode = false })
                    Text(stringResource(R.string.onb_mode_node))
                }
                if (!useLocalMode || hasExternalNode) {
                    OutlinedButton(onClick = onOpenConnections) {
                        Text(stringResource(R.string.action_add_node))
                    }
                }
            }
            3 -> SectionCard(title = stringResource(R.string.onb_step4_title)) {
                KillSwitchMode.entries.forEach { mode ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(
                            selected = state.profile.killSwitch == mode,
                            onClick = { onSelectKillSwitch(mode) },
                        )
                        Text(
                            when (mode) {
                                KillSwitchMode.AUTO_DIRECT_ALLOWED -> stringResource(R.string.ks_auto)
                                KillSwitchMode.SELECTIVE -> stringResource(R.string.ks_selective)
                                KillSwitchMode.STRICT -> stringResource(R.string.ks_strict)
                            },
                        )
                    }
                }
                if (state.profile.killSwitch == KillSwitchMode.STRICT && !hasExternalNode) {
                    WarningBanner(
                        title = stringResource(R.string.onb_step4_title),
                        body = stringResource(R.string.onb_strict_need_node),
                        tone = SemanticTone.DEGRADED,
                        actionLabel = stringResource(R.string.action_add_node),
                        onAction = onOpenConnections,
                    )
                }
            }
            else -> SectionCard(title = stringResource(R.string.onb_step5_title)) {
                Text(stringResource(R.string.onb_step5_body), style = MaterialTheme.typography.bodyMedium)
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            if (step > 0) {
                OutlinedButton(onClick = { step -= 1 }) {
                    Text(stringResource(R.string.action_back))
                }
            } else {
                Spacer(modifier = Modifier.weight(1f))
            }
            Button(
                onClick = {
                    if (step < 4) {
                        step += 1
                    } else {
                        onFinishAndStart()
                    }
                },
            ) {
                Text(
                    if (step < 4) {
                        stringResource(R.string.action_next)
                    } else {
                        stringResource(R.string.action_enable_bootfi)
                    },
                )
            }
        }
    }
}
