package org.bootfi.android.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.EngineEventDto
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import java.text.DateFormat
import java.util.Date

@Composable
fun DiagnosticsScreen(
    state: MainUiState,
    onRefreshDiagnostics: () -> Unit,
    onProbeAllNodes: () -> Unit,
    onCopiedFeedback: (String) -> Unit,
) {
    val context = LocalContext.current
    val copiedMsg = stringResource(R.string.feedback_copied)

    val createReportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        if (uri != null && state.diagnosticsPreview.isNotBlank()) {
            runCatching {
                context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use {
                    it.write(state.diagnosticsPreview)
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        onRefreshDiagnostics()
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionCard(title = stringResource(R.string.diag_summary_title)) {
            val diag = state.service.diagnostics
            Text(
                text = stringResource(
                    R.string.diag_counters,
                    diag.networkGeneration,
                    diag.policyVersion,
                    diag.totalUpBytes,
                    diag.totalDownBytes,
                ),
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = stringResource(
                    R.string.diag_net_identity,
                    state.service.networkState.transport,
                    state.service.networkState.identity,
                    state.service.networkState.privateDnsMode,
                ),
                style = MaterialTheme.typography.labelMedium,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onRefreshDiagnostics,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.diag_generate_preview))
                }
                OutlinedButton(
                    onClick = onProbeAllNodes,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_probe_all))
                }
            }
            if (state.diagnosticsPreview.isNotBlank()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("BootFI Diagnostics", state.diagnosticsPreview))
                            onCopiedFeedback(copiedMsg)
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.action_copy))
                    }
                    OutlinedButton(
                        onClick = {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_SUBJECT, "BootFI Diagnostics")
                                putExtra(Intent.EXTRA_TEXT, state.diagnosticsPreview)
                            }
                            context.startActivity(Intent.createChooser(send, context.getString(R.string.action_share)))
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.action_share))
                    }
                    OutlinedButton(
                        onClick = { createReportLauncher.launch("bootfi-diagnostics.json") },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.action_export_file))
                    }
                }
            }
        }

        if (state.diagnosticsPreview.isNotBlank()) {
            SectionCard(title = stringResource(R.string.diag_preview_title)) {
                Text(state.diagnosticsPreview, style = MaterialTheme.typography.labelMedium)
            }
        }

        SectionCard(title = stringResource(R.string.diag_events_title)) {
            if (state.service.recentEvents.isEmpty() && state.service.recentEventJsons.isEmpty()) {
                Text(stringResource(R.string.diag_events_empty), style = MaterialTheme.typography.bodyMedium)
            } else if (state.service.recentEvents.isNotEmpty()) {
                state.service.recentEvents.take(25).forEach { ev ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = formatEventHuman(ev),
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.weight(1f),
                        )
                        StatusBadge(
                            text = ev.eventType,
                            tone = if (ev.isBlockAction) SemanticTone.BLOCKED else SemanticTone.NEUTRAL,
                        )
                    }
                }
            } else {
                state.service.recentEventJsons.take(20).forEach { ev ->
                    Text(ev, style = MaterialTheme.typography.labelMedium)
                }
            }
        }
    }
}

private fun formatEventHuman(ev: EngineEventDto): String {
    val time = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(ev.timestampMs))
    val details = buildList {
        ev.appId?.let { add(it) }
        ev.reason?.let { add(it) }
    }.joinToString(" · ")
    return if (details.isNotEmpty()) "$time · $details" else "$time · ${ev.eventType}"
}
