package org.bootfi.android.ui.screens

import androidx.compose.foundation.layout.ColumnScope
import org.bootfi.android.data.SecretReadResult
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.KeyboardArrowUp
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.NodeKind
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.NodeEditorWireGuardFields(es: NodeEditorState, onGetSecret: (String?) -> String) {
    val colors = LocalBootfiColors.current
    with(es) {
    OutlinedTextField(
        value = wgPeerPub,
        onValueChange = { wgPeerPub = it },
        label = { Text(stringResource(R.string.field_wg_peer_pub)) },
        textStyle = BootfiMonoStyle,
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
    )
    val wgPrivStatusText = when {
        wgPriv.isNotBlank() -> stringResource(R.string.secret_status_replace)
        wgPrivStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
        wgPrivStatus is SecretReadResult.TemporarilyUnavailable || wgPrivStatus is SecretReadResult.Corrupted ->
            stringResource(R.string.secret_status_unavailable)
        else -> stringResource(R.string.secret_status_unset)
    }
    OutlinedTextField(
        value = wgPriv,
        onValueChange = { wgPriv = it },
        label = { Text(stringResource(R.string.field_wg_priv)) },
        supportingText = { Text(wgPrivStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
        textStyle = BootfiMonoStyle,
        visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = {
                if (!showSecret && wgPriv.isEmpty() && wgPrivStatus is SecretReadResult.Present) {
                    wgPriv = onGetSecret(initWg?.privateKeyRef)
                }
                showSecret = !showSecret
            }) {
                Icon(
                    imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = stringResource(if (showSecret) R.string.action_hide_secret else R.string.action_show_secret),
                )
            }
        },
        modifier = Modifier.fillMaxWidth(),
        singleLine = true,
    )
    QuietRow(
        title = stringResource(R.string.wg_advanced_section),
        showDivider = showWgAdvanced,
        onClick = { showWgAdvanced = !showWgAdvanced },
        trailing = {
            Icon(
                imageVector = if (showWgAdvanced) Icons.Outlined.KeyboardArrowUp else Icons.Outlined.KeyboardArrowDown,
                contentDescription = null,
                tint = colors.fgMuted,
            )
        },
    )
    if (showWgAdvanced) {
        OutlinedTextField(
            value = wgPsk,
            onValueChange = { wgPsk = it },
            label = { Text(stringResource(R.string.field_wg_psk)) },
            textStyle = BootfiMonoStyle,
            visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = wgLocalV4,
                onValueChange = { wgLocalV4 = it },
                label = { Text(stringResource(R.string.field_wg_local_v4)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = wgLocalV6,
                onValueChange = { wgLocalV6 = it },
                label = { Text(stringResource(R.string.field_wg_local_v6)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        OutlinedTextField(
            value = wgAllowedIps,
            onValueChange = { wgAllowedIps = it },
            label = { Text(stringResource(R.string.field_wg_allowed_ips)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = wgKeepalive,
                onValueChange = { wgKeepalive = it },
                label = { Text(stringResource(R.string.field_wg_keepalive)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = wgMtu,
                onValueChange = { wgMtu = it },
                label = { Text(stringResource(R.string.field_wg_mtu)) },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
    }
    QuietSwitchRow(
        title = stringResource(R.string.wg_awg_toggle),
        checked = awgEnabled,
        onCheckedChange = { awgEnabled = it },
        showDivider = awgEnabled,
    )
    if (awgEnabled) {
        Text(
            text = stringResource(R.string.wg_awg_note),
            style = MaterialTheme.typography.labelMedium,
            color = colors.fgMuted,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgJc,
                onValueChange = { awgJc = it },
                label = { Text("Jc") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgJmin,
                onValueChange = { awgJmin = it },
                label = { Text("Jmin") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgJmax,
                onValueChange = { awgJmax = it },
                label = { Text("Jmax") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgS1,
                onValueChange = { awgS1 = it },
                label = { Text("S1") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgS2,
                onValueChange = { awgS2 = it },
                label = { Text("S2") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgS3,
                onValueChange = { awgS3 = it },
                label = { Text("S3") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgS4,
                onValueChange = { awgS4 = it },
                label = { Text("S4") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgH1,
                onValueChange = { awgH1 = it },
                label = { Text("H1 min") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgH1Max,
                onValueChange = { awgH1Max = it },
                label = { Text("H1 max") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgH2,
                onValueChange = { awgH2 = it },
                label = { Text("H2 min") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgH2Max,
                onValueChange = { awgH2Max = it },
                label = { Text("H2 max") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgH3,
                onValueChange = { awgH3 = it },
                label = { Text("H3 min") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgH3Max,
                onValueChange = { awgH3Max = it },
                label = { Text("H3 max") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = awgH4,
                onValueChange = { awgH4 = it },
                label = { Text("H4 min") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            OutlinedTextField(
                value = awgH4Max,
                onValueChange = { awgH4Max = it },
                label = { Text("H4 max") },
                textStyle = BootfiMonoStyle,
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
        }
        OutlinedTextField(
            value = awgI1,
            onValueChange = { awgI1 = it },
            label = { Text("I1 CPS (AWG 2.0/3.1)") },
            placeholder = { Text("<b 0x...> <r 16> <t>") },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = awgI2,
            onValueChange = { awgI2 = it },
            label = { Text("I2 CPS") },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = awgI3,
            onValueChange = { awgI3 = it },
            label = { Text("I3 CPS") },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = awgI4,
            onValueChange = { awgI4 = it },
            label = { Text("I4 CPS") },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        OutlinedTextField(
            value = awgI5,
            onValueChange = { awgI5 = it },
            label = { Text("I5 CPS") },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        TextButton(
            onClick = {
                val gen = NodeKind.AmneziaWgConfig.generateRandom()
                awgJc = gen.jc.toString()
                awgJmin = gen.jmin.toString()
                awgJmax = gen.jmax.toString()
                awgS1 = gen.s1.toString()
                awgS2 = gen.s2.toString()
                awgS3 = gen.s3.toString()
                awgS4 = gen.s4.toString()
                awgH1 = gen.h1.toString()
                awgH1Max = gen.h1Max?.toString().orEmpty()
                awgH2 = gen.h2.toString()
                awgH2Max = gen.h2Max?.toString().orEmpty()
                awgH3 = gen.h3.toString()
                awgH3Max = gen.h3Max?.toString().orEmpty()
                awgH4 = gen.h4.toString()
                awgH4Max = gen.h4Max?.toString().orEmpty()
                validationError = null
            },
            modifier = Modifier.heightIn(min = 44.dp),
        ) {
            Text(stringResource(R.string.wg_awg_randomize), color = colors.accentFg)
        }
    }
    }
}

@Composable
internal fun ColumnScope.NodeEditorProxyOptionsFields(es: NodeEditorState, onGetSecret: (String?) -> String) {
    val colors = LocalBootfiColors.current
    with(es) {
    if (type == NewNodeType.HTTPS) {
        OutlinedTextField(
            value = sniOverride,
            onValueChange = { sniOverride = it },
            label = { Text(stringResource(R.string.field_sni_override)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = username,
            onValueChange = { username = it },
            label = { Text(stringResource(R.string.field_username_opt)) },
            textStyle = BootfiMonoStyle,
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
        val pwStatusText = when {
            password.isNotBlank() -> stringResource(R.string.secret_status_replace)
            pwStatus is SecretReadResult.Present -> stringResource(R.string.secret_status_saved)
            pwStatus is SecretReadResult.TemporarilyUnavailable || pwStatus is SecretReadResult.Corrupted ->
                stringResource(R.string.secret_status_unavailable)
            else -> stringResource(R.string.secret_status_unset)
        }
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(stringResource(R.string.field_password_opt)) },
            supportingText = { Text(pwStatusText, style = BootfiMonoStyle, color = colors.fgMuted) },
            textStyle = BootfiMonoStyle,
            visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                IconButton(onClick = {
                    if (!showSecret && password.isEmpty() && pwStatus is SecretReadResult.Present) {
                        password = onGetSecret(initPwRef)
                    }
                    showSecret = !showSecret
                }) {
                    Icon(
                        imageVector = if (showSecret) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                        contentDescription = null,
                    )
                }
            },
            modifier = Modifier.weight(1f),
            singleLine = true,
        )
    }
    Column {
        QuietSwitchRow(
            title = stringResource(R.string.field_allow_ipv6),
            checked = allowIpv6,
            onCheckedChange = { allowIpv6 = it },
        )
        if (type == NewNodeType.SOCKS5) {
            QuietSwitchRow(
                title = stringResource(R.string.field_udp_associate),
                checked = udpAssociate,
                onCheckedChange = { udpAssociate = it },
            )
            QuietSwitchRow(
                title = stringResource(R.string.field_remote_dns),
                checked = remoteDns,
                onCheckedChange = { remoteDns = it },
            )
        }
        if (type == NewNodeType.SOCKS5 || type == NewNodeType.HTTP) {
            QuietSwitchRow(
                title = stringResource(R.string.field_plaintext_auth),
                checked = allowPlaintextAuth,
                onCheckedChange = { allowPlaintextAuth = it },
                showDivider = false,
            )
        }
        if (type == NewNodeType.HTTPS) {
            QuietSwitchRow(
                title = stringResource(R.string.field_connect_udp),
                checked = connectUdp,
                onCheckedChange = { connectUdp = it },
            )
            QuietSwitchRow(
                title = stringResource(R.string.field_classical_curves),
                checked = allowClassicalCurves,
                onCheckedChange = { allowClassicalCurves = it },
                showDivider = false,
            )
        }
    }
    }
}
