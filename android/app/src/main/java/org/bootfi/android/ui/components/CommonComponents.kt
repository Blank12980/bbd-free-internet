package org.bootfi.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.ui.theme.StateBlocked
import org.bootfi.android.ui.theme.StateBlockedContainer
import org.bootfi.android.ui.theme.StateDegraded
import org.bootfi.android.ui.theme.StateDegradedContainer
import org.bootfi.android.ui.theme.StateDirect
import org.bootfi.android.ui.theme.StateDirectContainer
import org.bootfi.android.ui.theme.StateProtected
import org.bootfi.android.ui.theme.StateProtectedContainer

enum class SemanticTone {
    PROTECTED,
    DIRECT,
    WARNING,
    BLOCKED,
    NEUTRAL,
    DEGRADED,
}

@Composable
fun StatusBadge(
    text: String,
    tone: SemanticTone,
    modifier: Modifier = Modifier,
) {
    val (bg, fg) = when (tone) {
        SemanticTone.PROTECTED -> StateProtectedContainer to StateProtected
        SemanticTone.DIRECT -> StateDirectContainer to StateDirect
        SemanticTone.WARNING, SemanticTone.DEGRADED -> StateDegradedContainer to StateDegraded
        SemanticTone.BLOCKED -> StateBlockedContainer to StateBlocked
        SemanticTone.NEUTRAL ->
            MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(bg)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            color = fg,
            style = MaterialTheme.typography.labelMedium,
        )
    }
}

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    badge: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                )
                badge?.invoke()
            }
            content()
        }
    }
}

@Composable
fun WarningBanner(
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
    tone: SemanticTone = SemanticTone.WARNING,
    containerColor: Color? = null,
    accentColor: Color? = null,
) {
    val (defaultBg, defaultFg) = when (tone) {
        SemanticTone.PROTECTED -> StateProtectedContainer to StateProtected
        SemanticTone.DIRECT -> StateDirectContainer to StateDirect
        SemanticTone.BLOCKED -> StateBlockedContainer to StateBlocked
        SemanticTone.WARNING, SemanticTone.DEGRADED, SemanticTone.NEUTRAL ->
            StateDegradedContainer to StateDegraded
    }
    val bg = containerColor ?: defaultBg
    val fg = accentColor ?: defaultFg

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = bg),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(text = title, color = fg, style = MaterialTheme.typography.titleMedium)
            Text(text = body, color = Color(0xFF1F2937), style = MaterialTheme.typography.bodyMedium)
            if (actionLabel != null && onAction != null) {
                TextButton(onClick = onAction) {
                    Text(text = actionLabel, color = fg)
                }
            }
        }
    }
}

@Composable
fun LockdownStopDialog(
    onConfirmStop: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.lockdown_stop_title)) },
        text = { Text(stringResource(R.string.lockdown_stop_body)) },
        confirmButton = {
            TextButton(onClick = onConfirmStop) {
                Text(stringResource(R.string.action_stop_anyway), color = StateBlocked)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}
