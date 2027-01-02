package org.bootfi.android.ui.screens

import android.content.Intent
import android.provider.Settings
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.bootfi.android.R
import org.bootfi.android.model.AppRuleKind
import org.bootfi.android.model.DnsBackupEndpoint
import org.bootfi.android.model.DnsConfig
import org.bootfi.android.model.DnsFallbackMode
import org.bootfi.android.model.KillSwitchMode
import org.bootfi.android.model.LanPolicy
import org.bootfi.android.model.NodeKind
import org.bootfi.android.model.defaultBackupDohEndpoints
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiCard
import org.bootfi.android.ui.components.BootfiGhostButton
import org.bootfi.android.ui.components.BootfiTextField
import org.bootfi.android.ui.components.BootfiTonalButton
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSegmentedRow
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.components.safeStartActivity
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

private enum class DnsTab { TUNNEL, DOH, DOT, PLAIN }

@Composable
fun ProtectionScreen(
    state: MainUiState,
    onSelectKillSwitch: (KillSwitchMode) -> Unit,
    onSetDns: (DnsConfig) -> Unit,
    onSetAllowIpv6: (Boolean) -> Unit,
    onSetLanPolicy: (LanPolicy) -> Unit,
    onSetStartOnBoot: (Boolean) -> Unit,
    onSetMandatoryTunnelDefault: (Boolean) -> Unit,
    onUpdatePowerSettings: (org.bootfi.android.model.PowerSettings) -> Unit = {},
    onNavigateConnections: () -> Unit,
    onOpenManualApps: () -> Unit = {},
    onOpenPrivacyCenter: () -> Unit = {},
) {
    val colors = LocalBootfiColors.current
    val context = LocalContext.current
    val isRussian = isRussianLocale()

    val hasExternalNode = remember(state.profile.nodes) {
        state.profile.nodes.any { n ->
            n.enabled && n.kind !is NodeKind.Direct && n.kind !is NodeKind.LocalCompat
        }
    }

    var dohUrl by remember(state.profile.dns) {
        mutableStateOf((state.profile.dns as? DnsConfig.DoH)?.url ?: "https://dns.quad9.net/dns-query")
    }
    var dotHost by remember(state.profile.dns) {
        mutableStateOf((state.profile.dns as? DnsConfig.DoT)?.host ?: "dns.quad9.net")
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
    var fallbackMode by remember(state.profile.dns) {
        val mode = when (val d = state.profile.dns) {
            is DnsConfig.DoH -> d.fallbackMode
            is DnsConfig.DoT -> d.fallbackMode
            else -> DnsFallbackMode.BALANCED
        }
        mutableStateOf(mode)
    }
    var backupDoh by remember(state.profile.dns) {
        val list: List<DnsBackupEndpoint> = when (val d = state.profile.dns) {
            is DnsConfig.DoH -> d.backupDoh
            is DnsConfig.DoT -> d.backupDoh
            else -> defaultBackupDohEndpoints()
        }
        mutableStateOf(list)
    }
    var allowPlainFallback by remember(state.profile.dns) {
        val allow = when (val d = state.profile.dns) {
            is DnsConfig.DoH -> d.allowPlainUdpFallback
            is DnsConfig.DoT -> d.allowPlainUdpFallback
            else -> false
        }
        mutableStateOf(allow)
    }
    var dnsValidationErr by remember { mutableStateOf<String?>(null) }

    val selectedDnsTab = when (state.profile.dns) {
        DnsConfig.SystemTunnel -> DnsTab.TUNNEL
        is DnsConfig.DoH -> DnsTab.DOH
        is DnsConfig.DoT -> DnsTab.DOT
        is DnsConfig.PlainUdp -> DnsTab.PLAIN
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Card 1: Kill Switch
        BootfiCard(
            kicker = stringResource(R.string.prot_kill_switch_title),
            title = "Kill Switch",
            trailing = {
                val ksLabel = when {
                    state.service.isLockdownEnabled -> "Lockdown"
                    state.profile.killSwitch == KillSwitchMode.STRICT -> "Fail-Closed"
                    state.profile.killSwitch == KillSwitchMode.SELECTIVE -> stringResource(R.string.ks_selective)
                    else -> stringResource(R.string.ks_auto)
                }
                InlineStatusTag(
                    text = ksLabel,
                    tone = when {
                        state.service.isLockdownEnabled -> SemanticTone.DEGRADED
                        state.profile.killSwitch == KillSwitchMode.STRICT -> SemanticTone.PROTECTED
                        else -> SemanticTone.DIRECT
                    },
                    mono = true,
                )
            },
        ) {
            QuietSegmentedRow(
                items = listOf(
                    KillSwitchMode.STRICT to stringResource(R.string.ks_strict),
                    KillSwitchMode.SELECTIVE to stringResource(R.string.ks_selective),
                    KillSwitchMode.AUTO_DIRECT_ALLOWED to stringResource(R.string.ks_auto),
                ),
                selected = state.profile.killSwitch,
                onSelect = onSelectKillSwitch,
            )

            if (state.profile.killSwitch == KillSwitchMode.STRICT && !hasExternalNode) {
                QuietAlertStrip(
                    title = stringResource(R.string.banner_validation_title),
                    body = stringResource(R.string.onb_strict_need_node),
                    tone = SemanticTone.BLOCKED,
                    actionLabel = stringResource(R.string.action_nodes),
                    onAction = onNavigateConnections,
                )
            }

            if (state.profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS &&
                (state.profile.killSwitch == KillSwitchMode.STRICT || state.service.isLockdownEnabled)
            ) {
                QuietAlertStrip(
                    title = "LAN",
                    body = stringResource(R.string.prot_lan_lockdown_warn),
                    tone = SemanticTone.WARNING,
                )
            }

            QuietSwitchRow(
                title = stringResource(R.string.prot_mandatory_tunnel_default),
                checked = state.profile.defaultRule.kind == AppRuleKind.MANDATORY_TUNNEL,
                onCheckedChange = onSetMandatoryTunnelDefault,
            )
            QuietRow(
                title = "Always-on VPN (Android)",
                trailing = {
                    InlineStatusTag(
                        text = if (state.service.isAlwaysOn) stringResource(R.string.always_on_active) else stringResource(R.string.always_on_inactive),
                        tone = if (state.service.isAlwaysOn) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                        showDot = false,
                    )
                },
            )
            QuietRow(
                title = "Lockdown (Android)",
                showDivider = false,
                trailing = {
                    InlineStatusTag(
                        text = if (state.service.isLockdownEnabled) stringResource(R.string.lockdown_active) else stringResource(R.string.lockdown_inactive),
                        tone = if (state.service.isLockdownEnabled) SemanticTone.DEGRADED else SemanticTone.NEUTRAL,
                        showDot = false,
                    )
                },
            )
        }

        // Card 2: DNS Protection & Backups
        BootfiCard(
            kicker = stringResource(R.string.prot_dns_title),
            title = if (isRussian) "Защита DNS и резервы" else "DNS Protection & Backups",
        ) {
            QuietSegmentedRow(
                items = listOf(
                    DnsTab.DOH to "DoH",
                    DnsTab.DOT to "DoT",
                    DnsTab.TUNNEL to "Tunnel",
                    DnsTab.PLAIN to "UDP",
                ),
                selected = selectedDnsTab,
                onSelect = { tab ->
                    dnsValidationErr = null
                    when (tab) {
                        DnsTab.TUNNEL -> onSetDns(DnsConfig.SystemTunnel)
                        DnsTab.DOH -> {
                            val candidate = dohUrl.trim().takeIf { it.startsWith("https://", ignoreCase = true) }
                                ?: "https://dns.quad9.net/dns-query"
                            dohUrl = candidate
                            onSetDns(
                                DnsConfig.DoH(
                                    url = candidate,
                                    bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                                    fallbackMode = fallbackMode,
                                    backupDoh = backupDoh,
                                    allowPlainUdpFallback = allowPlainFallback,
                                ),
                            )
                        }
                        DnsTab.DOT -> {
                            val candidateHost = dotHost.trim().ifEmpty { "dns.quad9.net" }
                            val candidatePort = dotPort.toIntOrNull()?.takeIf { it in 1..65535 } ?: 853
                            dotHost = candidateHost
                            dotPort = candidatePort.toString()
                            onSetDns(
                                DnsConfig.DoT(
                                    host = candidateHost,
                                    port = candidatePort,
                                    bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                                    fallbackMode = fallbackMode,
                                    backupDoh = backupDoh,
                                    allowPlainUdpFallback = allowPlainFallback,
                                ),
                            )
                        }
                        DnsTab.PLAIN -> onSetDns(
                            DnsConfig.PlainUdp(
                                servers = plainServers.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                    .ifEmpty { listOf("1.1.1.1") },
                            ),
                        )
                    }
                },
            )

            when (state.profile.dns) {
                is DnsConfig.DoH -> {
                    BootfiTextField(
                        value = dohUrl,
                        onValueChange = { dohUrl = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = stringResource(R.string.field_doh_url),
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                    )
                    BootfiTextField(
                        value = dnsBootstrap,
                        onValueChange = { dnsBootstrap = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = stringResource(R.string.field_bootstrap_ips),
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                    )
                    dnsValidationErr?.let { Text(it, color = colors.errFg, style = MaterialTheme.typography.labelMedium) }
                    Button(
                        onClick = {
                            val trimmed = dohUrl.trim()
                            if (!trimmed.startsWith("https://", ignoreCase = true)) {
                                dnsValidationErr = "https://"
                            } else {
                                dnsValidationErr = null
                                val normalizedDoh = "https://" + trimmed.substring(8)
                                onSetDns(
                                    DnsConfig.DoH(
                                        url = normalizedDoh,
                                        bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                                        fallbackMode = fallbackMode,
                                        backupDoh = backupDoh,
                                        allowPlainUdpFallback = allowPlainFallback,
                                    ),
                                )
                            }
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_save))
                    }
                }
                is DnsConfig.DoT -> {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        BootfiTextField(
                            value = dotHost,
                            onValueChange = { dotHost = it },
                            modifier = Modifier.weight(1f),
                            label = stringResource(R.string.field_dot_host),
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                        )
                        BootfiTextField(
                            value = dotPort,
                            onValueChange = { dotPort = it },
                            modifier = Modifier.weight(0.6f),
                            label = stringResource(R.string.field_dot_port),
                            textStyle = BootfiMonoStyle,
                            singleLine = true,
                        )
                    }
                    BootfiTextField(
                        value = dnsBootstrap,
                        onValueChange = { dnsBootstrap = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = stringResource(R.string.field_bootstrap_ips),
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                    )
                    dnsValidationErr?.let { Text(it, color = colors.errFg, style = MaterialTheme.typography.labelMedium) }
                    Button(
                        onClick = {
                            val portNum = dotPort.toIntOrNull()
                            if (dotHost.trim().isEmpty() || portNum == null || portNum !in 1..65535) {
                                dnsValidationErr = "1–65535"
                            } else {
                                dnsValidationErr = null
                                onSetDns(
                                    DnsConfig.DoT(
                                        host = dotHost.trim(),
                                        port = portNum,
                                        bootstrapIps = dnsBootstrap.split(',').map { it.trim() }.filter { it.isNotEmpty() },
                                        fallbackMode = fallbackMode,
                                        backupDoh = backupDoh,
                                        allowPlainUdpFallback = allowPlainFallback,
                                    ),
                                )
                            }
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_save))
                    }
                }
                is DnsConfig.PlainUdp -> {
                    QuietAlertStrip(
                        title = stringResource(R.string.dns_plain_primary_warn),
                        body = plainServers,
                        tone = SemanticTone.DEGRADED,
                    )
                    BootfiTextField(
                        value = plainServers,
                        onValueChange = { plainServers = it },
                        modifier = Modifier.fillMaxWidth(),
                        label = stringResource(R.string.field_plain_dns_ips),
                        textStyle = BootfiMonoStyle,
                        singleLine = true,
                    )
                    Button(
                        onClick = {
                            onSetDns(
                                DnsConfig.PlainUdp(
                                    servers = plainServers.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                        .ifEmpty { listOf("1.1.1.1") },
                                ),
                            )
                        },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_save))
                    }
                }
                DnsConfig.SystemTunnel -> Unit
            }

            if (state.profile.dns is DnsConfig.DoH || state.profile.dns is DnsConfig.DoT) {
                Text(
                    text = stringResource(R.string.dns_fallback_title),
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.fgMuted,
                )
                QuietSegmentedRow(
                    items = listOf(
                        DnsFallbackMode.STRICT to stringResource(R.string.dns_fb_strict),
                        DnsFallbackMode.BALANCED to stringResource(R.string.dns_fb_balanced),
                        DnsFallbackMode.MAX_AVAILABILITY to stringResource(R.string.dns_fb_max),
                    ),
                    selected = fallbackMode,
                    onSelect = { nextMode ->
                        fallbackMode = nextMode
                        val updatedPlain = if (nextMode == DnsFallbackMode.MAX_AVAILABILITY) allowPlainFallback else false
                        allowPlainFallback = updatedPlain
                        when (val cur = state.profile.dns) {
                            is DnsConfig.DoH -> onSetDns(cur.copy(fallbackMode = nextMode, allowPlainUdpFallback = updatedPlain))
                            is DnsConfig.DoT -> onSetDns(cur.copy(fallbackMode = nextMode, allowPlainUdpFallback = updatedPlain))
                            else -> Unit
                        }
                    },
                )
                if (fallbackMode != DnsFallbackMode.STRICT && backupDoh.isNotEmpty()) {
                    val hostsText = backupDoh.joinToString(", ") {
                        it.url.removePrefix("https://").substringBefore('/')
                    }
                    Text(
                        text = stringResource(R.string.dns_backups_list_fmt, hostsText),
                        style = BootfiMonoStyle,
                        color = colors.fgMuted,
                    )
                }
                if (fallbackMode == DnsFallbackMode.MAX_AVAILABILITY) {
                    QuietSwitchRow(
                        title = stringResource(R.string.dns_allow_plain_fallback),
                        subtitle = stringResource(R.string.dns_allow_plain_fallback_sub),
                        checked = allowPlainFallback,
                        onCheckedChange = { checked ->
                            allowPlainFallback = checked
                            when (val cur = state.profile.dns) {
                                is DnsConfig.DoH -> onSetDns(cur.copy(fallbackMode = fallbackMode, allowPlainUdpFallback = checked))
                                is DnsConfig.DoT -> onSetDns(cur.copy(fallbackMode = fallbackMode, allowPlainUdpFallback = checked))
                                else -> Unit
                            }
                        },
                        showDivider = false,
                    )
                }
            }

            val dnsStatus = state.service.diagnostics.dnsStatus
            if (dnsStatus != null) {
                QuietAlertStrip(
                    title = stringResource(R.string.dns_runtime_provider_fmt, dnsStatus.providerLabel, dnsStatus.transport),
                    body = buildString {
                        if (dnsStatus.usingFallback) {
                            append(stringResource(R.string.dns_runtime_using_backup_fmt, dnsStatus.fallbackReason ?: "backup"))
                        }
                        dnsStatus.lastErrorCode?.let { err ->
                            if (isNotEmpty()) append("\n")
                            append(stringResource(R.string.dns_runtime_error_fmt, err))
                        }
                        if (isEmpty()) append("policy v${dnsStatus.policyVersion}")
                    },
                    tone = when {
                        dnsStatus.lastErrorCode != null -> SemanticTone.BLOCKED
                        dnsStatus.usingFallback -> SemanticTone.DEGRADED
                        else -> SemanticTone.PROTECTED
                    },
                )
            }

            if (state.service.networkState.privateDnsMode == "strict") {
                QuietAlertStrip(
                    title = stringResource(R.string.pdns_conflict_title, state.service.networkState.privateDnsServer.orEmpty()),
                    body = stringResource(R.string.pdns_conflict_body),
                    tone = SemanticTone.DEGRADED,
                    actionLabel = stringResource(R.string.prot_open_network_settings),
                    onAction = { safeStartActivity(context, Intent(Settings.ACTION_WIRELESS_SETTINGS)) },
                )
            }
        }

        // Card 3: Network & Startup
        BootfiCard(title = stringResource(R.string.prot_network_options)) {
            QuietSwitchRow(
                title = stringResource(R.string.prot_ipv6),
                subtitle = if (isRussian) "Перехватывать или блокировать IPv6-трафик" else "Tunnel or block IPv6 traffic",
                checked = state.profile.allowIpv6,
                onCheckedChange = onSetAllowIpv6,
            )
            QuietSwitchRow(
                title = stringResource(R.string.prot_lan),
                subtitle = if (isRussian) "Доступ к локальной сети 192.168.x.x / 10.x.x.x" else "Allow local subnets 192.168.x.x / 10.x.x.x",
                checked = state.profile.lanPolicy == LanPolicy.ALLOW_PRIVATE_SUBNETS,
                onCheckedChange = { allow ->
                    onSetLanPolicy(if (allow) LanPolicy.ALLOW_PRIVATE_SUBNETS else LanPolicy.BLOCK)
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.prot_autostart),
                subtitle = if (isRussian) "Поднимать VPN после перезагрузки устройства" else "Start VPN automatically after reboot",
                checked = state.startOnBoot,
                onCheckedChange = onSetStartOnBoot,
            )
            QuietRow(
                title = stringResource(R.string.profiles_manual_apps_title),
                subtitle = stringResource(R.string.profiles_manual_apps_desc_fmt, state.profile.appRules.size),
                onClick = onOpenManualApps,
                showDivider = false,
            )
        }

        // Card 3b: Banking Apps VPN Bypass & Auto-Pause
        val bankSettings = state.profile.powerSettings
        val installedBanksCount = remember(bankSettings.customBankPackages) {
            org.bootfi.android.data.BankingAppsCatalog.resolveInstalledBankingPackages(
                pm = context.packageManager,
                customPackages = bankSettings.customBankPackages,
                ownPackage = context.packageName,
            ).size
        }
        var showAddBankDialog by remember { mutableStateOf(false) }
        var customBankPkgInput by remember { mutableStateOf("") }
        val hasUsage = remember { org.bootfi.android.data.UsageStatsCollector.hasUsageAccess(context) }
        val hasA11y = org.bootfi.android.service.BootfiSiteAccessibilityService.serviceConnected

        BootfiCard(title = stringResource(R.string.bank_card_kicker)) {
            QuietSwitchRow(
                title = stringResource(R.string.bank_exclude_title),
                subtitle = stringResource(R.string.bank_exclude_sub_fmt, installedBanksCount),
                checked = bankSettings.excludeBankingApps,
                onCheckedChange = { checked ->
                    onUpdatePowerSettings(bankSettings.copy(excludeBankingApps = checked))
                },
            )
            QuietSwitchRow(
                title = stringResource(R.string.bank_autopause_title),
                subtitle = stringResource(R.string.bank_autopause_sub),
                checked = bankSettings.autoPauseOnBankApps,
                onCheckedChange = { checked ->
                    onUpdatePowerSettings(bankSettings.copy(autoPauseOnBankApps = checked))
                },
            )
            if (bankSettings.autoPauseOnBankApps && !hasUsage && !hasA11y) {
                QuietAlertStrip(
                    title = stringResource(R.string.bank_autopause_title),
                    body = stringResource(R.string.bank_autopause_perm_hint),
                    tone = SemanticTone.WARNING,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BootfiGhostButton(
                        text = stringResource(R.string.bank_open_usage_settings),
                        onClick = { safeStartActivity(context, Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                    )
                    BootfiGhostButton(
                        text = stringResource(R.string.bank_open_a11y_settings),
                        onClick = { safeStartActivity(context, Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
                        modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                    )
                }
            }
            QuietRow(
                title = stringResource(R.string.bank_add_custom_btn),
                subtitle = stringResource(R.string.bank_custom_count_fmt, bankSettings.customBankPackages.size),
                onClick = { showAddBankDialog = true },
                showDivider = false,
            )
        }

        if (showAddBankDialog) {
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { showAddBankDialog = false },
                title = { Text(stringResource(R.string.bank_add_custom_title)) },
                text = {
                    OutlinedTextField(
                        value = customBankPkgInput,
                        onValueChange = { customBankPkgInput = it },
                        placeholder = { Text(stringResource(R.string.bank_add_custom_hint)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                },
                confirmButton = {
                    Button(
                        onClick = {
                            val norm = org.bootfi.android.data.BankingAppsCatalog.normalizePackage(customBankPkgInput)
                            if (norm != null) {
                                onUpdatePowerSettings(
                                    bankSettings.copy(customBankPackages = bankSettings.customBankPackages + norm),
                                )
                            }
                            customBankPkgInput = ""
                            showAddBankDialog = false
                        },
                    ) {
                        Text(stringResource(R.string.action_save))
                    }
                },
                dismissButton = {
                    OutlinedButton(onClick = { showAddBankDialog = false }) {
                        Text(stringResource(R.string.action_cancel))
                    }
                },
            )
        }

        // Bottom 2-button row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            BootfiGhostButton(
                text = stringResource(R.string.prot_open_android_vpn_settings),
                icon = Icons.AutoMirrored.Outlined.OpenInNew,
                onClick = { safeStartActivity(context, Intent(Settings.ACTION_VPN_SETTINGS)) },
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            )
            BootfiTonalButton(
                text = stringResource(R.string.privacy_center_open),
                onClick = onOpenPrivacyCenter,
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
            )
        }

        Text(
            text = stringResource(R.string.prot_privacy_note),
            style = MaterialTheme.typography.labelMedium,
            color = colors.fgMuted,
        )
        Spacer(Modifier.height(12.dp))
    }
}
