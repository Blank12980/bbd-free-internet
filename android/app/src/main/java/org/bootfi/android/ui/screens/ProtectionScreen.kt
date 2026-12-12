package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.SectionCard
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.StatusBadge
import org.bootfi.android.ui.components.WarningBanner

@Composable
fun ProtectionScreen(
    state: MainUiState,
    onSelectKillSwitch: (KillSwitchMode) -> Unit,
    onSetDns: (DnsConfig) -> Unit,
    onSetAllowIpv6: (Boolean) -> Unit,
    onSetLanPolicy: (LanPolicy) -> Unit,
    onSetStartOnBoot: (Boolean) -> Unit,
    onSetMandatoryTunnelDefault: (Boolean) -> Unit,
) {
    val context = LocalContext.current

    var dohUrl by remember(state.profile.dns) {
        mutableStateOf((state.profile.dns as? DnsConfig.DoH)?.url ?: "https://dns.google/dns-query")
    }
    var dotHost by remember(state.profile.dns) {
        mutableStateOf((state.profile.dns as? DnsConfig.DoT)?.host ?: "dns.google")
    }
    var dotPort by remember(state.profile.dns) {
        mutableStateOf(((state.profile.dns as? DnsConfig.DoT)?.port ?: 853).toString())
    }
    var dnsBootstrap by remember(state.profile.dns) {
        val list = when (val d = state.profile.dns) {
            is DnsConfig.DoH -> d.bootstrapIps
            is DnsConfig.DoT -> d.bootstrapIps
            else -> listOf("8.8.8.8", "8.8.4.4")
        }
        mutableStateOf(list.joinToString(", "))
    }
    var plainServers by remember(state.profile.dns) {
        val list = (state.profile.dns as? DnsConfig.PlainUdp)?.servers ?: listOf("1.1.1.1")
        mutableStateOf(list.joinToString(", "))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionCard(
            title = stringResource(R.string.prot_kill_switch_title),
            badge = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    StatusBadge(
                        text = if (state.service.isAlwaysOn) {
                            stringResource(R.string.always_on_active)
                        } else {
                            stringResource(R.string.always_on_inactive)
                        },
                        tone = if (state.service.isAlwaysOn) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                    )
                    StatusBadge(
                        text = if (state.service.isLockdownEnabled) {
                            stringResource(R.string.lockdown_active)
                        } else {
                            stringResource(R.string.lockdown_inactive)
                        },
                        tone = if (state.service.isLockdownEnabled) SemanticTone.PROTECTED else SemanticTone.WARNING,
                    )
                }
            },
        ) {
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
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.prot_mandatory_tunnel_default))
                Switch(
                    checked = state.profile.defaultRule.kind == AppRuleKind.MANDATORY_TUNNEL,
                    onCheckedChange = onSetMandatoryTunnelDefault,
                )
            }
            OutlinedButton(
                onClick = {
                    context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                },
            ) {
                Text(stringResource(R.string.prot_open_android_vpn_settings))
            }
        }

        SectionCard(title = stringResource(R.string.prot_dns_title)) {
            val dns = state.profile.dns
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = dns is DnsConfig.SystemTunnel,
                    onClick = { onSetDns(DnsConfig.SystemTunnel) },
                    label = { Text("Tunnel DNS") },
                )
                FilterChip(
                    selected = dns is DnsConfig.DoH,
                    onClick = {
                        onSetDns(
                            DnsConfig.DoH(
                                url = dohUrl.trim(),
                                bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                            ),
                        )
                    },
                    label = { Text("DoH") },
                )
                FilterChip(
                    selected = dns is DnsConfig.DoT,
                    onClick = {
                        onSetDns(
                            DnsConfig.DoT(
                                host = dotHost.trim(),
                                port = dotPort.toIntOrNull() ?: 853,
                                bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                            ),
                        )
                    },
                    label = { Text("DoT") },
                )
                FilterChip(
                    selected = dns is DnsConfig.PlainUdp,
                    onClick = {
                        onSetDns(
                            DnsConfig.PlainUdp(
                                servers = plainServers.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                    .ifEmpty { listOf("1.1.1.1") },
                            ),
                        )
                    },
                    label = { Text("Plain UDP") },
                )
            }

            if (dns is DnsConfig.DoH) {
                OutlinedTextField(
                    value = dohUrl,
                    onValueChange = { dohUrl = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_doh_url)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = dnsBootstrap,
                    onValueChange = { dnsBootstrap = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_bootstrap_ips)) },
                    singleLine = true,
                )
                Button(onClick = {
                    onSetDns(
                        DnsConfig.DoH(
                            url = dohUrl.trim(),
                            bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                        ),
                    )
                }) {
                    Text(stringResource(R.string.action_save))
                }
            } else if (dns is DnsConfig.DoT) {
                OutlinedTextField(
                    value = dotHost,
                    onValueChange = { dotHost = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_dot_host)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = dotPort,
                    onValueChange = { dotPort = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_dot_port)) },
                    singleLine = true,
                )
                OutlinedTextField(
                    value = dnsBootstrap,
                    onValueChange = { dnsBootstrap = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_bootstrap_ips)) },
                    singleLine = true,
                )
                Button(onClick = {
                    onSetDns(
                        DnsConfig.DoT(
                            host = dotHost.trim(),
                            port = dotPort.toIntOrNull() ?: 853,
                            bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                        ),
                    )
                }) {
                    Text(stringResource(R.string.action_save))
                }
            } else if (dns is DnsConfig.PlainUdp) {
                OutlinedTextField(
                    value = plainServers,
                    onValueChange = { plainServers = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.field_plain_dns_ips)) },
                    singleLine = true,
                )
                Button(onClick = {
                    onSetDns(
                        DnsConfig.PlainUdp(
                            servers = plainServers.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                .ifEmpty { listOf("1.1.1.1") },
                        ),
                    )
                }) {
                    Text(stringResource(R.string.action_save))
                }
            }

            if (state.service.networkState.privateDnsMode == "strict") {
                WarningBanner(
                    title = stringResource(
                        R.string.pdns_conflict_title,
                        state.service.networkState.privateDnsServer.orEmpty(),
                    ),
                    body = stringResource(R.string.pdns_conflict_body),
                    tone = SemanticTone.DEGRADED,
                    actionLabel = stringResource(R.string.prot_open_network_settings),
                    onAction = {
                        context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                    },
                )
            }
        }

        SectionCard(title = stringResource(R.string.prot_network_options)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.prot_ipv6))
                Switch(checked = state.profile.allowIpv6, onCheckedChange = onSetAllowIpv6)
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.prot_lan))
                Switch(
                    checked = state.profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS,
                    onCheckedChange = { allow ->
                        onSetLanPolicy(
                            if (allow) LanPolicy.ALLOW_PRIVATE_SUBNETS else LanPolicy.BLOCK,
                        )
                    },
                )
            }
            if (state.profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
                (state.profile.killSwitch == KillSwitchMode.STRICT || state.service.isLockdownEnabled)
            ) {
                Text(
                    text = stringResource(R.string.prot_lan_lockdown_warn),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.prot_autostart))
                Switch(checked = state.startOnBoot, onCheckedChange = onSetStartOnBoot)
            }
            Text(stringResource(R.string.prot_privacy_note), style = MaterialTheme.typography.labelMedium)
        }
    }
}
