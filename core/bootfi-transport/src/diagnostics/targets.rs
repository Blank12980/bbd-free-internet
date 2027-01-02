use crate::diag_l7::L7ProbeSpec;
use bootfi_model::{
    AvailabilityDiagMode, DomainProfileConfig, DomainRouteAction, DomainStrategyMethod,
};
use std::collections::HashSet;
use std::net::Ipv4Addr;

/// Stage 2.4: Check response bodies up to 64 KiB so freezes at 16–34 KiB are always caught.
pub(super) const BODY_PROBE_CAP_BYTES: usize = 65_536;

#[derive(Clone, Copy)]
pub(super) struct TargetSpec {
    pub(super) id: &'static str,
    pub(super) category: &'static str,
    pub(super) label: &'static str,
    pub(super) host: &'static str,
    pub(super) port: u16,
    pub(super) is_tls: bool,
    pub(super) fixed_ip: Option<[u8; 4]>,
    pub(super) check_http80: bool,
    pub(super) check_body_probe: bool,
    pub(super) check_quic: bool,
    pub(super) check_ws_upgrade: bool,
}

#[derive(Clone)]
pub(super) struct DynTargetSpec {
    pub(super) id: String,
    pub(super) category: String,
    pub(super) label: String,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) is_tls: bool,
    pub(super) fixed_ip: Option<[u8; 4]>,
    pub(super) check_http80: bool,
    pub(super) check_body_probe: bool,
    pub(super) check_quic: bool,
    pub(super) check_ws_upgrade: bool,
    pub(super) profile_id: Option<String>,
    pub(super) service_id: Option<String>,
    pub(super) strategy_chain: Vec<DomainStrategyMethod>,
    pub(super) l7_spec: Option<L7ProbeSpec>,
}

impl From<TargetSpec> for DynTargetSpec {
    fn from(s: TargetSpec) -> Self {
        Self {
            id: s.id.to_string(),
            category: s.category.to_string(),
            label: s.label.to_string(),
            host: s.host.to_string(),
            port: s.port,
            is_tls: s.is_tls,
            fixed_ip: s.fixed_ip,
            check_http80: s.check_http80,
            check_body_probe: s.check_body_probe,
            check_quic: s.check_quic,
            check_ws_upgrade: s.check_ws_upgrade
                && !s.host.eq_ignore_ascii_case(crate::gateway::HOST),
            profile_id: None,
            service_id: None,
            strategy_chain: Vec::new(),
            l7_spec: s
                .host
                .eq_ignore_ascii_case(crate::gateway::HOST)
                .then(crate::gateway::spec),
        }
    }
}

#[cfg(test)]
pub(super) fn build_targets_from_domain_profiles(
    profiles: &[DomainProfileConfig],
    mode: AvailabilityDiagMode,
) -> Vec<DynTargetSpec> {
    build_targets_from_domain_profiles_scoped(profiles, mode, false)
}

pub(super) fn build_targets_from_domain_profiles_scoped(
    profiles: &[DomainProfileConfig],
    mode: AvailabilityDiagMode,
    focused: bool,
) -> Vec<DynTargetSpec> {
    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();

    for prof in profiles {
        if !prof.enabled {
            continue;
        }
        let chain = if prof.strategy_chain.is_empty() {
            vec![
                DomainStrategyMethod::Direct,
                DomainStrategyMethod::DpiDesync,
                DomainStrategyMethod::UserProxy,
                DomainStrategyMethod::WssRelay,
            ]
        } else {
            prof.strategy_chain
                .iter()
                .copied()
                .filter(|m| {
                    !matches!(
                        m,
                        DomainStrategyMethod::SmartDns | DomainStrategyMethod::SmartDnsWithDesync
                    )
                })
                .collect()
        };

        for rule in &prof.rules {
            if !rule.enabled || matches!(rule.action, DomainRouteAction::Block) {
                continue;
            }
            let is_tg = rule.telegram_ws_bridge || rule.id == "telegram";
            if rule.probes.is_empty() {
                if let Some(first_domain) = rule.domains.first() {
                    let norm = first_domain
                        .trim()
                        .trim_start_matches("*.")
                        .to_ascii_lowercase();
                    if !norm.is_empty() && seen_keys.insert(format!("{norm}:443")) {
                        out.push(DynTargetSpec {
                            id: format!("{}_{}", prof.id, rule.id),
                            category: rule.id.clone(),
                            label: rule.label.clone(),
                            host: norm,
                            port: 443,
                            is_tls: true,
                            fixed_ip: None,
                            check_http80: false,
                            check_body_probe: false,
                            check_quic: false,
                            check_ws_upgrade: is_tg,
                            profile_id: Some(prof.id.clone()),
                            service_id: Some(rule.id.clone()),
                            strategy_chain: chain.clone(),
                            l7_spec: Some(L7ProbeSpec {
                                http_path: "/".to_string(),
                                ok_http_statuses: Vec::new(),
                                geo_block_markers: Vec::new(),
                                check_geo_block: false,
                                check_body_20kb: false,
                            }),
                        });
                    }
                }
            } else {
                let probe_limit = if mode == AvailabilityDiagMode::Quick {
                    2
                } else {
                    rule.probes.len()
                };
                for (p_idx, probe) in rule.probes.iter().take(probe_limit).enumerate() {
                    let norm_host = probe.host.trim().to_ascii_lowercase();
                    if norm_host.is_empty() {
                        continue;
                    }
                    let dedup_key = format!("{}:{}", norm_host, probe.port);
                    if !seen_keys.insert(dedup_key) {
                        continue;
                    }
                    let fixed_ip = norm_host.parse::<Ipv4Addr>().ok().map(|v4| v4.octets());
                    let suffix = if p_idx == 0 {
                        String::new()
                    } else {
                        format!("_{}", p_idx + 1)
                    };
                    out.push(DynTargetSpec {
                        id: format!("{}_{}{}", prof.id, rule.id, suffix),
                        category: rule.id.clone(),
                        label: if p_idx == 0 {
                            rule.label.clone()
                        } else {
                            format!("{} ({})", rule.label, probe.host)
                        },
                        host: norm_host,
                        port: probe.port,
                        is_tls: probe.is_tls,
                        fixed_ip,
                        check_http80: false,
                        check_body_probe: probe.check_body_20kb,
                        check_quic: probe.check_quic && !rule.block_quic_443,
                        check_ws_upgrade: probe.check_ws_upgrade
                            && !probe.host.eq_ignore_ascii_case(crate::gateway::HOST),
                        profile_id: Some(prof.id.clone()),
                        service_id: Some(rule.id.clone()),
                        strategy_chain: chain.clone(),
                        l7_spec: probe.is_tls.then(|| L7ProbeSpec::from(probe)),
                    });
                }
            }

            if is_tg && !focused && seen_keys.insert("kws2.web.telegram.org:443".to_string()) {
                out.push(DynTargetSpec {
                    id: "telegram_ws2".to_string(),
                    category: "telegram".to_string(),
                    label: format!("{} (WS DC2)", rule.label),
                    host: "kws2.web.telegram.org".to_string(),
                    port: 443,
                    is_tls: true,
                    fixed_ip: Some([149, 154, 167, 220]),
                    check_http80: false,
                    check_body_probe: false,
                    check_quic: false,
                    check_ws_upgrade: true,
                    profile_id: Some(prof.id.clone()),
                    service_id: Some(rule.id.clone()),
                    strategy_chain: chain.clone(),
                    l7_spec: None,
                });
            }
            if is_tg
                && !focused
                && mode == AvailabilityDiagMode::Full
                && seen_keys.insert("kws4.web.telegram.org:443".to_string())
            {
                out.push(DynTargetSpec {
                    id: "telegram_ws4".to_string(),
                    category: "telegram".to_string(),
                    label: format!("{} (WS DC4)", rule.label),
                    host: "kws4.web.telegram.org".to_string(),
                    port: 443,
                    is_tls: true,
                    fixed_ip: None,
                    check_http80: false,
                    check_body_probe: false,
                    check_quic: false,
                    check_ws_upgrade: true,
                    profile_id: Some(prof.id.clone()),
                    service_id: Some(rule.id.clone()),
                    strategy_chain: chain.clone(),
                    l7_spec: None,
                });
            }
        }
    }
    out
}

pub(super) const QUICK_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "youtube_web",
        category: "youtube",
        label: "YouTube Web",
        host: "www.youtube.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: true,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "youtube_app_api",
        category: "youtube",
        label: "YouTube App API",
        host: "youtubei.googleapis.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "youtube_cdn",
        category: "youtube",
        label: "YouTube Video CDN",
        host: "redirector.googlevideo.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc2_ip",
        category: "telegram",
        label: "Telegram DC2 IP",
        host: "149.154.167.50",
        port: 443,
        is_tls: false,
        fixed_ip: Some([149, 154, 167, 50]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_ws2",
        category: "telegram",
        label: "Telegram WS Gateway",
        host: "kws2.web.telegram.org",
        port: 443,
        is_tls: true,
        fixed_ip: Some([149, 154, 167, 220]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: true,
    },
    TargetSpec {
        id: "discord_web",
        category: "discord",
        label: "Discord",
        host: "discord.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "whatsapp_chat",
        category: "whatsapp",
        label: "WhatsApp Chat",
        host: "e1.whatsapp.net",
        port: 443,
        is_tls: false,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
];

pub(super) const FULL_EXTRA_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "youtube_thumbs",
        category: "youtube",
        label: "YouTube Thumbnails",
        host: "i.ytimg.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "whatsapp_web",
        category: "whatsapp",
        label: "WhatsApp Web",
        host: "web.whatsapp.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc4_ip",
        category: "telegram",
        label: "Telegram DC4 IP",
        host: "149.154.167.91",
        port: 443,
        is_tls: false,
        fixed_ip: Some([149, 154, 167, 91]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc5_ip",
        category: "telegram",
        label: "Telegram DC5 IP",
        host: "91.108.56.100",
        port: 443,
        is_tls: false,
        fixed_ip: Some([91, 108, 56, 100]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_ws4",
        category: "telegram",
        label: "Telegram WS DC4",
        host: "kws4.web.telegram.org",
        port: 443,
        is_tls: true,
        fixed_ip: Some([149, 154, 167, 220]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: true,
    },
    TargetSpec {
        id: "discord_gw",
        category: "discord",
        label: "Discord Gateway",
        host: "gateway.discord.gg",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: true,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "github_web",
        category: "reference",
        label: "GitHub (Ref)",
        host: "github.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: true,
        check_body_probe: true,
        check_quic: false,
        check_ws_upgrade: false,
    },
];
