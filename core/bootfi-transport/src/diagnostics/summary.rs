use crate::diag_l7::parse_desync_strategy_name;
use crate::local_compat::{strategy_name, strategy_tcp_mss, strategy_to_desync_mode};
use crate::telegram_ws::is_telegram_dc_ip;
use bootfi_model::{
    is_private_or_lan_ip, AvailabilityDiagSummary, BlockRootCause, DomainStrategyMethod,
    LocalCompatProfile, LockLayerState, ResolvedDomainStrategy, ServiceCheckStatus,
    ServiceTargetReport,
};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

use super::direct_helpers::DirectStageOutcome;
use super::strategy_select::*;

/// Pure summary builder computing counts, blockers, and winning desync recommendation
/// both globally and per service category (`youtube`, `discord`, `telegram`, etc.),
/// plus per-service `ResolvedDomainStrategy` bindings across stacked domain profiles.
pub fn build_summary(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
) -> AvailabilityDiagSummary {
    build_summary_with_smart_dns(
        base_internet_ok,
        working_doh_servers,
        quic_blocked,
        targets,
        Vec::new(),
    )
}

pub(super) fn build_summary_with_smart_dns(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
) -> AvailabilityDiagSummary {
    build_summary_with_smart_dns_and_penalties(
        base_internet_ok,
        working_doh_servers,
        quic_blocked,
        targets,
        working_smart_dns,
        &BTreeMap::new(),
    )
}

pub(super) fn parse_edge_override_from_bypass(
    bypass: Option<&str>,
) -> (Option<String>, Option<u16>) {
    let Some(raw) = bypass else {
        return (None, None);
    };
    let rest = raw
        .strip_prefix("cf_clean_edge:")
        .or_else(|| raw.strip_prefix("edge:"))
        .unwrap_or(raw);
    if let Ok(sa) = rest.parse::<SocketAddr>() {
        if !is_private_or_lan_ip(sa.ip()) {
            return (Some(sa.ip().to_string()), Some(sa.port()));
        }
    }
    if let Ok(ip) = rest.parse::<IpAddr>() {
        if !is_private_or_lan_ip(ip) {
            return (Some(ip.to_string()), None);
        }
    }
    (None, None)
}

pub(super) fn ensure_report_lock_diagnosis(out: &mut DirectStageOutcome, whitelist_active: bool) {
    let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
    let is_passing = matches!(
        out.report.status,
        ServiceCheckStatus::OkDirect
            | ServiceCheckStatus::OkWithDesync
            | ServiceCheckStatus::OkViaSmartDns
            | ServiceCheckStatus::OkViaProxy
            | ServiceCheckStatus::OkViaRelay
    );

    if whitelist_active
        && (out.report.status == ServiceCheckStatus::IpTcpBlocked
            || out.used_cf_edge
            || out.edge_ip_override.is_some()
            || out.report.proxy_node_id.is_some()
            || (out.report.category == "telegram"
                && out.report.winning_method == Some(DomainStrategyMethod::TelegramWs)))
    {
        state.whitelist_blocked = true;
    }
    if out.used_cf_edge {
        state.whitelist_blocked = true;
        if state.whitelist_bypass.is_none() {
            if let (Some(ip), port) = (
                out.edge_ip_override,
                out.port_override.unwrap_or(out.report.port),
            ) {
                state.whitelist_bypass =
                    Some(format!("cf_clean_edge:{}", SocketAddr::new(ip, port)));
            } else {
                state.whitelist_bypass = Some("cf_clean_edge".to_string());
            }
        }
    } else if let Some(ip) = out.edge_ip_override {
        if state.whitelist_bypass.is_none() {
            let port = out.port_override.unwrap_or(out.report.port);
            state.whitelist_bypass = Some(format!("edge:{}", SocketAddr::new(ip, port)));
        }
    } else if out.report.status == ServiceCheckStatus::OkWithDesync
        && out
            .report
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("CF Proxy"))
    {
        state.whitelist_blocked = true;
        state
            .whitelist_bypass
            .get_or_insert_with(|| "telegram_cf_proxy".to_string());
    }

    match out.report.root_cause {
        BlockRootCause::DnsPoisoned => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "dns_poison".to_string());
        }
        BlockRootCause::PathDpiTls => {
            state.tspu_blocked = true;
            state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
        }
        BlockRootCause::PathDpi16kThrottle => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "throttle_16k".to_string());
        }
        BlockRootCause::PathIpBlocked => {
            if whitelist_active {
                state.whitelist_blocked = true;
            } else {
                state.tspu_blocked = true;
                state
                    .tspu_kind
                    .get_or_insert_with(|| "ip_block".to_string());
            }
        }
        BlockRootCause::PathCertMitm => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "cert_mitm".to_string());
        }
        BlockRootCause::ServiceGeoBlocked => {
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "geo_block".to_string());
        }
        BlockRootCause::ServiceWafChallenge => {
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "waf_challenge".to_string());
        }
        BlockRootCause::BothPathAndService => {
            state.tspu_blocked = true;
            state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "geo_block".to_string());
        }
        BlockRootCause::None
        | BlockRootCause::ServiceOutage
        | BlockRootCause::ServiceRateLimited
        | BlockRootCause::ServiceAccessDenied
        | BlockRootCause::Inconclusive
        | BlockRootCause::NetworkOffline => {}
    }

    let is_external_win = matches!(
        out.report.status,
        ServiceCheckStatus::OkViaProxy | ServiceCheckStatus::OkViaRelay
    );
    let tspu_strat = if is_external_win {
        out.outer_desync
    } else {
        out.outer_desync.or(out.combo_desync)
    };
    if let Some(strat) = tspu_strat {
        state.tspu_blocked = true;
        state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
        state.tspu_bypass = Some(strategy_name(strat).to_string());
    } else if out.report.status == ServiceCheckStatus::OkWithDesync {
        if let Some(ref best) = out.report.best_desync {
            if parse_desync_strategy_name(best).is_some() {
                state.tspu_blocked = true;
                state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                state.tspu_bypass.get_or_insert_with(|| best.clone());
            }
        }
    }

    if matches!(
        out.report.status,
        ServiceCheckStatus::OkViaProxy | ServiceCheckStatus::OkViaRelay
    ) {
        if let Some(ref nid) = out.report.proxy_node_id {
            let prefix = if out.report.status == ServiceCheckStatus::OkViaRelay {
                "wss_relay"
            } else {
                "proxy"
            };
            if state.target_site_blocked && state.target_site_bypass.is_none() {
                state.target_site_bypass = Some(format!("{prefix}:{nid}"));
            }
            if state.whitelist_blocked && state.whitelist_bypass.is_none() {
                state.whitelist_bypass = Some(format!("{prefix}:{nid}"));
            }
            if state.tspu_blocked && state.tspu_bypass.is_none() {
                state.tspu_bypass = Some(format!("{prefix}:{nid}"));
            }
        }
    }

    state.unlocked = is_passing;
    out.report.lock_diagnosis = Some(state);
}

pub(super) fn format_lock_stack_detail(
    state: &LockLayerState,
    base_label: &str,
    rtt_ms: u32,
) -> String {
    let mut parts = Vec::with_capacity(3);
    if state.whitelist_blocked {
        let how = state.whitelist_bypass.as_deref().unwrap_or("edge");
        parts.push(format!("L1 whitelist→{how}"));
    }
    if state.tspu_blocked {
        let how = state.tspu_bypass.as_deref().unwrap_or("desync");
        parts.push(format!("L2 tspu→{how}"));
    }
    if state.target_site_blocked {
        let how = state.target_site_bypass.as_deref().unwrap_or(base_label);
        parts.push(format!("L3 site→{how}"));
    }
    if parts.is_empty() {
        format!("{base_label} ({rtt_ms} ms)")
    } else {
        format!("{} ({rtt_ms} ms)", parts.join(" + "))
    }
}

pub(super) fn build_summary_with_smart_dns_and_penalties(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
    penalized: &BTreeMap<String, Vec<String>>,
) -> AvailabilityDiagSummary {
    build_summary_with_context(
        base_internet_ok,
        false,
        working_doh_servers,
        quic_blocked,
        targets,
        working_smart_dns,
        penalized,
    )
}

pub(super) fn build_summary_with_context(
    base_internet_ok: bool,
    whitelist_active: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
    penalized: &BTreeMap<String, Vec<String>>,
) -> AvailabilityDiagSummary {
    let mut direct_ok_count = 0u32;
    let mut bypass_ok_count = 0u32;
    let mut blocked_count = 0u32;
    let mut layered_unlock_count = 0u32;
    let mut telegram_ip_blocked = false;
    let mut strat_wins: HashMap<&'static str, (u32, u64)> = HashMap::new();
    let mut cat_wins: HashMap<String, HashMap<&'static str, (u32, u64)>> = HashMap::new();
    let mut fallback_strat_wins: HashMap<&'static str, (u32, u64)> = HashMap::new();
    let mut fallback_cat_wins: HashMap<String, HashMap<&'static str, (u32, u64)>> = HashMap::new();
    let mut recommended_telegram_dc_ips = BTreeMap::new();
    let mut resolved_service_strategies: BTreeMap<String, ResolvedDomainStrategy> = BTreeMap::new();

    let mut telegram_ws_passing = false;

    for t in targets {
        if t.lock_diagnosis
            .as_ref()
            .is_some_and(|l| l.unlocked && l.is_multi_layer())
        {
            layered_unlock_count += 1;
        }
        match t.status {
            ServiceCheckStatus::OkDirect => direct_ok_count += 1,
            ServiceCheckStatus::OkWithDesync
            | ServiceCheckStatus::OkViaSmartDns
            | ServiceCheckStatus::OkViaProxy
            | ServiceCheckStatus::OkViaRelay => bypass_ok_count += 1,
            ServiceCheckStatus::DpiTlsBlock
            | ServiceCheckStatus::DpiThrottle16k
            | ServiceCheckStatus::IpTcpBlocked
            | ServiceCheckStatus::DnsBlocked
            | ServiceCheckStatus::CertMitm
            | ServiceCheckStatus::GeoBlocked
            | ServiceCheckStatus::WafBlocked
            | ServiceCheckStatus::BothPathAndGeoBlocked
            | ServiceCheckStatus::NetworkOffline => blocked_count += 1,
            ServiceCheckStatus::ServiceUnavailable => {}
        }
        let is_tg_ws_or_mtproto = t.id.starts_with("telegram_ws")
            || t.winning_method == Some(DomainStrategyMethod::TelegramWs)
            || {
                let h = t.host.trim().to_ascii_lowercase();
                (h.ends_with(".web.telegram.org")
                    && (h.starts_with("kws") || h.starts_with("zws") || h.starts_with("vesta")))
                    || h.parse::<IpAddr>().is_ok_and(is_telegram_dc_ip)
            };
        if is_tg_ws_or_mtproto
            && matches!(
                t.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            )
        {
            telegram_ws_passing = true;
            if let Some(ref ip_str) = t.resolved_ip {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    if is_telegram_dc_ip(ip) {
                        let h = t.host.trim().to_ascii_lowercase();
                        let explicit_dc = if t.id == "telegram_ws1"
                            || h.starts_with("kws1")
                            || h.starts_with("zws1")
                            || h.starts_with("pluto.")
                        {
                            Some(1u8)
                        } else if t.id == "telegram_ws2"
                            || h.starts_with("kws2")
                            || h.starts_with("zws2")
                            || h.starts_with("venus.")
                        {
                            Some(2u8)
                        } else if t.id == "telegram_ws3"
                            || h.starts_with("kws3")
                            || h.starts_with("zws3")
                            || h.starts_with("aurora.")
                        {
                            Some(3u8)
                        } else if t.id == "telegram_ws4"
                            || h.starts_with("kws4")
                            || h.starts_with("zws4")
                            || h.starts_with("vesta.")
                        {
                            Some(4u8)
                        } else if t.id == "telegram_ws5"
                            || h.starts_with("kws5")
                            || h.starts_with("zws5")
                            || h.starts_with("flora.")
                        {
                            Some(5u8)
                        } else {
                            None
                        };
                        if let Some(dc) = explicit_dc
                            .or_else(|| crate::telegram_ws::telegram_ip_to_dc(ip).map(|(dc, _)| dc))
                        {
                            recommended_telegram_dc_ips.insert(dc, ip_str.clone());
                        }
                    }
                }
            }
        }
        if t.category == "telegram"
            && t.tls_ok.is_none()
            && t.status == ServiceCheckStatus::IpTcpBlocked
        {
            telegram_ip_blocked = true;
        }
        // Count coverage across targets. Retries on other endpoints of one target
        // contribute only its best successful latency, regardless of completion order.
        let mut target_wins = BTreeMap::new();
        for s in t.strategies.iter().filter(|s| s.ok) {
            if let Some((_, canon, _)) = canonical_strategy_info(&s.strategy) {
                let rtt = u64::from(s.tls_rtt_ms.unwrap_or(5000));
                let best = target_wins.entry(canon).or_insert(rtt);
                *best = (*best).min(rtt);
            }
        }
        let role_for_target =
            crate::service_role::service_role(&t.category, &t.host, t.host.parse().ok());
        for (canon, rtt) in target_wins {
            {
                let fb = fallback_strat_wins.entry(canon).or_insert((0, 0));
                fb.0 += 1;
                fb.1 += rtt;
            }
            if !t.category.is_empty() && t.category != "reference" {
                let fb_cat = fallback_cat_wins
                    .entry(t.category.clone())
                    .or_default()
                    .entry(canon)
                    .or_insert((0, 0));
                fb_cat.0 += 1;
                fb_cat.1 += rtt;
            }
            if is_strategy_penalized(penalized, role_for_target, canon) {
                continue;
            }
            {
                let entry = strat_wins.entry(canon).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += rtt;
            }
            if !t.category.is_empty() && t.category != "reference" {
                let cat_entry = cat_wins
                    .entry(t.category.clone())
                    .or_default()
                    .entry(canon)
                    .or_insert((0, 0));
                cat_entry.0 += 1;
                cat_entry.1 += rtt;
            }
        }

        if let (Some(ref pid), Some(ref sid)) = (&t.profile_id, &t.service_id) {
            let key = format!("{pid}:{sid}");
            let is_ok = matches!(
                t.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaSmartDns
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            );
            let method = t.winning_method.unwrap_or(match t.status {
                ServiceCheckStatus::OkDirect => DomainStrategyMethod::Direct,
                ServiceCheckStatus::OkWithDesync => {
                    if t.best_desync.as_deref().is_some_and(|s| {
                        s.contains("ws") || s.contains("cf_") || s.contains("mtproto")
                    }) {
                        DomainStrategyMethod::TelegramWs
                    } else {
                        DomainStrategyMethod::DpiDesync
                    }
                }
                ServiceCheckStatus::OkViaSmartDns => {
                    if t.best_desync.is_some() {
                        DomainStrategyMethod::SmartDnsWithDesync
                    } else {
                        DomainStrategyMethod::SmartDns
                    }
                }
                ServiceCheckStatus::OkViaProxy => DomainStrategyMethod::UserProxy,
                ServiceCheckStatus::OkViaRelay => DomainStrategyMethod::WssRelay,
                _ => DomainStrategyMethod::Direct,
            });
            let desync_mode = t
                .best_desync
                .as_deref()
                .and_then(parse_desync_strategy_name)
                .map(strategy_to_desync_mode);
            let tcp_mss = t
                .best_desync
                .as_deref()
                .and_then(parse_desync_strategy_name)
                .and_then(|s| strategy_tcp_mss(s, &LocalCompatProfile::default()));
            let is_tg_static_web = sid == "telegram"
                && t.host
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case("web.telegram.org");
            let should_insert = if t.status == ServiceCheckStatus::ServiceUnavailable
                || is_tg_static_web
            {
                false
            } else {
                match resolved_service_strategies.get(&key) {
                    None => true,
                    Some(prev) => {
                        let is_bypass_method = method != DomainStrategyMethod::Direct;
                        let prev_is_bypass = prev.method != DomainStrategyMethod::Direct;
                        if sid == "telegram" {
                            let prev_ok = prev_is_bypass || prev.root_cause == BlockRootCause::None;
                            let upgrade_direct_to_desync = !prev_is_bypass
                                && is_ok
                                && matches!(
                                    method,
                                    DomainStrategyMethod::DpiDesync
                                        | DomainStrategyMethod::SmartDnsWithDesync
                                        | DomainStrategyMethod::TelegramWs
                                );
                            (is_ok && !prev_ok) || upgrade_direct_to_desync
                        } else {
                            let prev_healthy_direct =
                                !prev_is_bypass && prev.root_cause == BlockRootCause::None;
                            let overwrite_direct_with_block = prev_healthy_direct && !is_ok;
                            let upgrade_with_bypass = is_ok && is_bypass_method && !prev_is_bypass;
                            let replace_offline =
                                is_ok && prev.root_cause == BlockRootCause::NetworkOffline;
                            overwrite_direct_with_block || upgrade_with_bypass || replace_offline
                        }
                    }
                }
            };
            let active_layers = t
                .lock_diagnosis
                .as_ref()
                .map(|l| l.active_layers())
                .unwrap_or_default();
            let outer_desync_mode = t
                .lock_diagnosis
                .as_ref()
                .and_then(|l| l.tspu_bypass.as_deref())
                .and_then(parse_desync_strategy_name)
                .map(strategy_to_desync_mode)
                .filter(|_| {
                    matches!(
                        method,
                        DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
                    )
                });
            let (edge_ip_override, edge_port_override) = t
                .lock_diagnosis
                .as_ref()
                .map(|l| parse_edge_override_from_bypass(l.whitelist_bypass.as_deref()))
                .unwrap_or((None, None));
            let binding = ResolvedDomainStrategy {
                method,
                root_cause: t.root_cause,
                desync_mode,
                tcp_mss,
                smart_dns_id: t.smart_dns_id.clone(),
                backup_smart_dns_id: t.backup_smart_dns_id.clone(),
                proxy_node_id: t.proxy_node_id.clone(),
                rtt_ms: t.tls_rtt_ms.or(t.tcp_rtt_ms),
                detail: t.detail.clone(),
                active_layers,
                outer_desync_mode,
                edge_ip_override,
                edge_port_override,
            };
            if is_ok
                && (t.port == 443 || t.tls_ok == Some(true) || binding.edge_port_override.is_some())
                && t.host.parse::<IpAddr>().is_err()
            {
                resolved_service_strategies.insert(
                    format!("{key}@{}", t.host.to_ascii_lowercase()),
                    binding.clone(),
                );
            }
            if should_insert {
                resolved_service_strategies.insert(key, binding);
            }
        }
    }

    if strat_wins.is_empty() && !fallback_strat_wins.is_empty() {
        strat_wins = fallback_strat_wins;
    }
    let (recommended_desync_mode, recommended_strategy_label) =
        match rank_winning_strategy(strat_wins, penalized, "*") {
            Some((strat, name)) => (Some(strategy_to_desync_mode(strat)), Some(name.to_string())),
            None => (None, None),
        };

    let mut recommended_category_modes = BTreeMap::new();
    for (cat, fb_wins) in fallback_cat_wins {
        let wins = cat_wins.remove(&cat).unwrap_or(fb_wins);
        if let Some((strat, _)) = rank_winning_strategy(wins, penalized, &cat) {
            recommended_category_modes.insert(cat, strategy_to_desync_mode(strat));
        }
    }
    for t in targets {
        if t.category.is_empty()
            || t.category == "reference"
            || t.host.trim().is_empty()
            || t.status != ServiceCheckStatus::OkWithDesync
        {
            continue;
        }
        let Some(target_mode) = t
            .best_desync
            .as_deref()
            .and_then(parse_desync_strategy_name)
            .map(strategy_to_desync_mode)
        else {
            continue;
        };
        let cat_mode = recommended_category_modes.get(&t.category).copied();
        if cat_mode != Some(target_mode) {
            let cat_mode_passed_target = cat_mode.is_some_and(|cm| {
                t.strategies.iter().any(|s| {
                    s.ok && parse_desync_strategy_name(s.strategy.as_str())
                        .map(strategy_to_desync_mode)
                        == Some(cm)
                })
            });
            if !cat_mode_passed_target {
                recommended_category_modes.insert(t.host.trim().to_ascii_lowercase(), target_mode);
            }
        }
    }

    if telegram_ws_passing {
        telegram_ip_blocked = false;
    }

    let effective_base_internet_ok = base_internet_ok || direct_ok_count > 0 || bypass_ok_count > 0;

    let verdict_code = if !effective_base_internet_ok {
        "network_offline"
    } else if recommended_desync_mode.is_some() || bypass_ok_count > 0 {
        "desync_recommended"
    } else if whitelist_active && bypass_ok_count == 0 {
        "whitelist_restricted"
    } else if telegram_ip_blocked && blocked_count == 0 {
        "telegram_ip_blocked"
    } else if blocked_count > 0 {
        "dpi_or_ip_blocked"
    } else {
        "all_direct_ok"
    }
    .to_string();

    // Stage 4.2: Collect services where at least one QUIC probe confirmed HTTP/3 status.
    let mut verified_quic_services: Vec<String> = Vec::new();
    for t in targets {
        if !t.category.is_empty()
            && t.category != "reference"
            && t.quic_probes
                .iter()
                .any(|p| p.verified_ms.is_some() && p.http_status.is_some())
            && !verified_quic_services.contains(&t.category)
        {
            verified_quic_services.push(t.category.clone());
        }
    }
    verified_quic_services.sort();

    AvailabilityDiagSummary {
        base_internet_ok: effective_base_internet_ok,
        whitelist_active,
        working_doh_servers,
        quic_blocked,
        telegram_ip_blocked,
        recommended_desync_mode,
        recommended_strategy_label,
        recommended_category_modes,
        recommended_telegram_dc_ips,
        direct_ok_count,
        bypass_ok_count,
        blocked_count,
        layered_unlock_count,
        verdict_code,
        resolved_service_strategies,
        working_smart_dns,
        strategy_stats_delta: BTreeMap::new(),
        verified_quic_services,
        recommended_fake_sni: None,
    }
}
