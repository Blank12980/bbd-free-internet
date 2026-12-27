package org.bootfi.android.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.bootfi.android.BuildConfig
import org.bootfi.android.R
import org.bootfi.android.data.TelemetryCollector
import org.bootfi.android.data.DomainProfileDefaults
import org.bootfi.android.model.AvailabilityDiagMode
import org.bootfi.android.model.PrivacyConsentState
import org.bootfi.android.model.ProfileConfig
import org.bootfi.android.ui.MainUiState
import org.bootfi.android.ui.components.BootfiElevatedCard
import org.bootfi.android.ui.components.BootfiLogo
import org.bootfi.android.ui.components.InlineStatusTag
import org.bootfi.android.ui.components.QuietAlertStrip
import org.bootfi.android.ui.components.QuietRow
import org.bootfi.android.ui.components.QuietSectionHeader
import org.bootfi.android.ui.components.QuietSwitchRow
import org.bootfi.android.ui.components.SemanticTone
import org.bootfi.android.ui.components.isRussianLocale
import org.bootfi.android.ui.theme.BootfiMonoStyle
import org.bootfi.android.ui.theme.LocalBootfiColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OnboardingScreen(
    state: MainUiState,
    onOpenConnectionsAfterSkip: () -> Unit,
    onSkip: () -> Unit,
    onRunCalibration: (AvailabilityDiagMode, ProfileConfig, PrivacyConsentState, (Boolean) -> Unit) -> Unit,
    onCancelAutoTune: () -> Unit = {},
    onCompleteDraft: (draftProfile: ProfileConfig, draftConsents: PrivacyConsentState, startVpn: Boolean) -> Unit,
) {
    val colors = LocalBootfiColors.current
    var step by remember { mutableIntStateOf(0) }

    val basePackProfile = remember(state.profile.domainProfiles) {
        val list = state.profile.domainProfiles.ifEmpty { DomainProfileDefaults.defaultDomainProfiles() }
        list.firstOrNull { it.id == DomainProfileDefaults.PACK_BASE_ID } ?: DomainProfileDefaults.basePackProfile()
    }
    var basePackEnabled by remember(basePackProfile.id) { mutableStateOf(true) }
    var rememberNetworks by remember(state.privacyConsents.rememberNetworkStrategies) { mutableStateOf(state.privacyConsents.rememberNetworkStrategies) }
    var backgroundAutoTune by remember(state.privacyConsents.backgroundAutoTuneProbes) { mutableStateOf(state.privacyConsents.backgroundAutoTuneProbes) }
    var autoUpdates by remember(state.privacyConsents.autoCheckUpdates) { mutableStateOf(state.privacyConsents.autoCheckUpdates) }
    var allowTelemetry by remember(state.privacyConsents.allowAnonymousTelemetry) {
        mutableStateOf(state.privacyConsents.allowAnonymousTelemetry)
    }
    var showTelemetrySampleDialog by remember { mutableStateOf(false) }
    val isRussian = isRussianLocale()

    val buildDraftProfile: () -> ProfileConfig = {
        val seeded = DomainProfileDefaults.seedDefaultsIfEmpty(state.profile)
        val updated = seeded.copy(
            domainProfiles = seeded.domainProfiles.map { dp ->
                if (dp.id == DomainProfileDefaults.PACK_BASE_ID) {
                    dp.copy(enabled = basePackEnabled)
                } else {
                    dp
                }
            },
        )
        DomainProfileDefaults.enforceExternalNodeGate(updated)
    }

    val buildDraftConsents: () -> PrivacyConsentState = {
        state.privacyConsents.copy(
            autoCheckUpdates = autoUpdates,
            backgroundAutoTuneProbes = backgroundAutoTune,
            allowSmartDnsRelay = false,
            rememberNetworkStrategies = rememberNetworks,
            allowAnonymousTelemetry = allowTelemetry,
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(
            modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "0${step + 1} / 03",
                    style = BootfiMonoStyle,
                    color = colors.fgMuted,
                )
                TextButton(
                    onClick = {
                        if (state.calibration.inProgress) onCancelAutoTune()
                        if (step >= 1) {
                            onCompleteDraft(buildDraftProfile(), buildDraftConsents(), false)
                        } else {
                            onSkip()
                        }
                    },
                    modifier = Modifier.heightIn(min = 44.dp),
                ) {
                    Text(
                        text = if (step == 2) stringResource(R.string.onb_skip_calibration) else stringResource(R.string.onb_skip),
                        color = colors.accentFg,
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                for (i in 0 until 3) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(4.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (i <= step) colors.accent else colors.surfaceHighest),
                    )
                }
            }
        }

        BootfiElevatedCard(
            radius = 28.dp,
            contentPadding = 18.dp,
            modifier = Modifier.widthIn(max = 520.dp),
        ) {
            if (step == 0) {
                Box(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    BootfiLogo(size = 72.dp, tint = colors.accentFg)
                }
            }

        when (step) {
            // Step 1: Out-of-the-box Base Pack only + explanation for Social & AI packs
            0 -> {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = stringResource(R.string.onb_step1_title),
                        style = MaterialTheme.typography.headlineMedium,
                        color = colors.fg,
                        textAlign = TextAlign.Center,
                    )
                    Text(
                        text = stringResource(R.string.onb_profiles_subtitle),
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.fgMuted,
                        textAlign = TextAlign.Center,
                    )
                }

                QuietSectionHeader(title = stringResource(R.string.onb_select_profiles_title))

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, if (basePackEnabled) colors.accentBorder else colors.border),
                    onClick = { basePackEnabled = !basePackEnabled },
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = basePackEnabled,
                            onCheckedChange = { basePackEnabled = it },
                            colors = CheckboxDefaults.colors(
                                checkedColor = colors.accent,
                                checkmarkColor = colors.onAccent,
                            ),
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = basePackProfile.name,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.fg,
                            )
                            Text(
                                text = basePackProfile.description,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.fgMuted,
                            )
                        }
                        InlineStatusTag(
                            text = "${basePackProfile.rules.size}",
                            tone = if (basePackEnabled) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                            showDot = false,
                        )
                    }
                }

                QuietAlertStrip(
                    title = stringResource(R.string.onb_step1_extra_packs_title),
                    body = stringResource(R.string.onb_step1_extra_packs_body),
                    tone = SemanticTone.NEUTRAL,
                    actionLabel = stringResource(R.string.profiles_open_nodes_action),
                    onAction = {
                        onCompleteDraft(buildDraftProfile(), buildDraftConsents(), false)
                        onOpenConnectionsAfterSkip()
                    },
                )
            }

            // Step 2: Out-of-the-box architecture & autonomy controls (no Smart DNS bypass)
            1 -> {
                QuietSectionHeader(title = stringResource(R.string.onb_defaults_title))
                Column {
                    QuietRow(
                        title = stringResource(R.string.onb_rule_precedence_title),
                        subtitle = stringResource(R.string.onb_rule_precedence_sub),
                        trailing = { Text("Apps > Domains", style = BootfiMonoStyle, color = colors.accentFg) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar1_title),
                        subtitle = stringResource(R.string.onb_pillar1_sub),
                        trailing = { Text(if (isRussian) "каждые 6ч" else "6h check", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                    QuietRow(
                        title = stringResource(R.string.onb_pillar2_title),
                        subtitle = stringResource(R.string.onb_pillar2_sub),
                        trailing = { Text(if (isRussian) "0 логов" else "0 logs", style = BootfiMonoStyle, color = colors.fgMuted) },
                    )
                }
                QuietSwitchRow(
                    title = stringResource(R.string.privacy_toggle_bg_probes),
                    checked = backgroundAutoTune,
                    onCheckedChange = { backgroundAutoTune = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.onb_consent_remember),
                    checked = rememberNetworks,
                    onCheckedChange = { rememberNetworks = it },
                )
                QuietSwitchRow(
                    title = stringResource(R.string.onb_consent_updates),
                    checked = autoUpdates,
                    onCheckedChange = { autoUpdates = it },
                    showDivider = false,
                )

                Spacer(Modifier.height(4.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surface,
                    border = BorderStroke(
                        1.dp,
                        if (allowTelemetry) colors.accentBorder else colors.border,
                    ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.onb_telemetry_card_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.fg,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(Modifier.width(8.dp))
                            InlineStatusTag(
                                text = if (!allowTelemetry) {
                                    stringResource(R.string.onb_telemetry_badge_off)
                                } else if (BuildConfig.BUILD_CHANNEL == "research") {
                                    stringResource(R.string.v2_research_badge)
                                } else {
                                    stringResource(R.string.onb_telemetry_badge_on)
                                },
                                tone = if (allowTelemetry) SemanticTone.PROTECTED else SemanticTone.NEUTRAL,
                                showDot = true,
                            )
                        }
                        Text(
                            text = stringResource(R.string.onb_telemetry_card_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.fgMuted,
                        )
                        OutlinedButton(
                            onClick = { showTelemetrySampleDialog = true },
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(colors.borderWidth, colors.borderStrong),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 42.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.onb_telemetry_inspect_json),
                                color = colors.accentFg,
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (allowTelemetry) {
                                Button(
                                    onClick = { allowTelemetry = true },
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.accent,
                                        contentColor = colors.onAccent,
                                    ),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.onb_telemetry_choice_enable),
                                        maxLines = 2,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                                OutlinedButton(
                                    onClick = { allowTelemetry = false },
                                    shape = RoundedCornerShape(999.dp),
                                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.onb_telemetry_choice_disable),
                                        color = colors.fg,
                                        maxLines = 2,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                            } else {
                                OutlinedButton(
                                    onClick = { allowTelemetry = true },
                                    shape = RoundedCornerShape(999.dp),
                                    border = BorderStroke(colors.borderWidth, colors.borderStrong),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.onb_telemetry_choice_enable),
                                        color = colors.fg,
                                        maxLines = 2,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                                Button(
                                    onClick = { allowTelemetry = false },
                                    shape = RoundedCornerShape(999.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.surfaceHighest,
                                        contentColor = colors.fg,
                                    ),
                                    modifier = Modifier.weight(1f).heightIn(min = 44.dp),
                                ) {
                                    Text(
                                        text = stringResource(R.string.onb_telemetry_choice_disable),
                                        maxLines = 2,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Step 3 (final): Interactive live Strategy Auto-Tune for Wi-Fi / Mobile
            2 -> {
                OnboardingAutoTuneStep(
                    state = state,
                    onRunCalibration = onRunCalibration,
                    onCancelAutoTune = onCancelAutoTune,
                    buildDraftProfile = buildDraftProfile,
                    buildDraftConsents = buildDraftConsents,
                )
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        if (step < 2) {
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
                    onClick = { step += 1 },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text(
                        if (step == 0) {
                            stringResource(R.string.action_next)
                        } else {
                            stringResource(R.string.onb_to_calibration)
                        },
                    )
                }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { onCompleteDraft(buildDraftProfile(), buildDraftConsents(), true) },
                    enabled = !state.calibration.inProgress,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text(stringResource(R.string.onb_save_and_start))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = { step -= 1 },
                        enabled = !state.calibration.inProgress,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.action_back), color = colors.fg)
                    }
                    OutlinedButton(
                        onClick = { onCompleteDraft(buildDraftProfile(), buildDraftConsents(), false) },
                        enabled = !state.calibration.inProgress,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(colors.borderWidth, colors.borderStrong),
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    ) {
                        Text(stringResource(R.string.onb_save_without_start), color = colors.fg)
                    }
                }
            }
        }
    }
    }

    if (showTelemetrySampleDialog) {
        val sampleJson = remember {
            TelemetryCollector.samplePreviewJson(
                appVersion = BuildConfig.VERSION_NAME,
                buildChannel = BuildConfig.BUILD_CHANNEL,
            )
        }
        AlertDialog(
            onDismissRequest = { showTelemetrySampleDialog = false },
            containerColor = colors.surfaceHigh,
            titleContentColor = colors.fg,
            textContentColor = colors.fgMuted,
            title = {
                Text(
                    text = stringResource(R.string.onb_telemetry_sample_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 380.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.onb_telemetry_sample_caption),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.fgMuted,
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surface,
                        border = BorderStroke(1.dp, colors.border),
                    ) {
                        Text(
                            text = sampleJson,
                            style = BootfiMonoStyle,
                            color = colors.fg,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showTelemetrySampleDialog = false }) {
                    Text(stringResource(R.string.action_done), color = colors.accentFg)
                }
            },
        )
    }
}
