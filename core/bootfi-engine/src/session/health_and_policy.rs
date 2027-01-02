use bootfi_model::{
    is_private_or_lan_ip, DnsConfig, DnsFallbackMode, DomainRouteAction, DomainStrategyMethod,
    FailureClass, NetworkGeneration, NodeKind, PolicyVersion, ProfileConfig, ServiceRuntimeHealth,
    TcpDesyncMode, TransportProto,
};
use bootfi_transport::{classify_sni_category, is_telegram_dc_ip, SocketProtector};
#[cfg(test)]
use bootfi_transport::{DesyncStrategy, AUTO_CHAIN};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::sync::mpsc;

use super::caches::*;
use super::types::*;

pub(super) fn classify_flow_service(
    sni: Option<&str>,
    dst_ip: IpAddr,
    app_pkg: Option<&str>,
    domain_rule_id: Option<&str>,
) -> Option<&'static str> {
    if let Some(rule_id) = domain_rule_id {
        match rule_id {
            "youtube" => return Some("youtube"),
            "telegram" => return Some("telegram"),
            "discord" => return Some("discord"),
            "whatsapp" => return Some("whatsapp"),
            _ => {}
        }
    }
    if is_telegram_dc_ip(dst_ip) {
        return Some("telegram");
    }
    if let Some(host) = sni {
        if let cat @ ("youtube" | "telegram" | "discord" | "whatsapp") = classify_sni_category(host)
        {
            return Some(cat);
        }
    }
    if let Some(pkg) = app_pkg {
        let p = pkg.trim().to_ascii_lowercase();
        if p.starts_with("com.google.android.youtube")
            || (p.contains("revanced") && p.contains("youtube"))
        {
            return Some("youtube");
        }
        if p.starts_with("org.telegram")
            || p.starts_with("org.thunderdog.challegram")
            || p.starts_with("tw.nekomimi.nekogram")
            || p.starts_with("xyz.nextalone.nagram")
        {
            return Some("telegram");
        }
        if p.starts_with("com.discord") {
            return Some("discord");
        }
        if p.starts_with("com.whatsapp") {
            return Some("whatsapp");
        }
    }
    None
}

pub(super) struct ServiceHealthEmitCheck<'a> {
    pub(super) previous_consecutive: u32,
    pub(super) current: &'a ServiceRuntimeHealth,
    pub(super) midstream_stall: bool,
    pub(super) used_fallback: bool,
    pub(super) down_bytes: u64,
    pub(super) failure_present: bool,
    pub(super) last_emit_ms: Option<u64>,
    pub(super) now_ms: u64,
}

pub(super) fn should_emit_service_health_event(c: ServiceHealthEmitCheck<'_>) -> bool {
    let ServiceHealthEmitCheck {
        previous_consecutive,
        current,
        midstream_stall,
        used_fallback,
        down_bytes,
        failure_present,
        last_emit_ms,
        now_ms,
    } = c;
    if previous_consecutive >= 2 && current.consecutive_failures == 0 {
        return true;
    }
    let throttle_ok = last_emit_ms.is_none_or(|prev| now_ms.saturating_sub(prev) >= 5_000);
    if !throttle_ok {
        return false;
    }
    current.consecutive_failures >= 2
        || midstream_stall
        || (used_fallback && !failure_present && down_bytes > 0)
}

pub(super) struct ServiceHealthUpdateInput {
    pub(super) service_category: &'static str,
    pub(super) strategy_name: Option<String>,
    pub(super) failed_explicit_strategy: Option<String>,
    pub(super) down_bytes: u64,
    pub(super) midstream_stall: bool,
    pub(super) used_fallback: bool,
    pub(super) failure: Option<FailureClass>,
}

pub(super) fn apply_service_health_update(
    map: &mut BTreeMap<String, ServiceRuntimeHealth>,
    upd: ServiceHealthUpdateInput,
) {
    let ServiceHealthUpdateInput {
        service_category,
        strategy_name,
        failed_explicit_strategy,
        down_bytes,
        midstream_stall,
        used_fallback,
        failure,
    } = upd;
    if matches!(
        failure,
        Some(FailureClass::ClientCancelled | FailureClass::PolicyDenied)
    ) {
        return;
    }
    let entry = map.entry(service_category.to_string()).or_default();
    if used_fallback {
        entry.fallback_count = entry.fallback_count.saturating_add(1);
        if let Some(ref fs) = failed_explicit_strategy {
            entry.last_failed_strategy = Some(fs.clone());
        }
    }
    if failure.is_some() || midstream_stall {
        entry.failure_count = entry.failure_count.saturating_add(1);
        if midstream_stall {
            entry.stall_count = entry.stall_count.saturating_add(1);
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if let Some(sn) = failed_explicit_strategy.or(strategy_name) {
            entry.last_failed_strategy = Some(sn);
        }
    } else if down_bytes > 0 && used_fallback {
        entry.fallback_success_count = entry.fallback_success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.active_strategy = strategy_name;
    } else if down_bytes > 0 {
        entry.success_count = entry.success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        if let Some(sn) = strategy_name {
            entry.active_strategy = Some(sn);
        }
    }
}

pub(super) struct EmitServiceHealthInput {
    pub(super) epoch: (NetworkGeneration, PolicyVersion),
    pub(super) service_category: Option<&'static str>,
    pub(super) strategy_name: Option<String>,
    pub(super) failed_explicit_strategy: Option<String>,
    pub(super) down_bytes: u64,
    pub(super) midstream_stall: bool,
    pub(super) used_fallback: bool,
    pub(super) failure: Option<FailureClass>,
}

pub(super) async fn emit_boundary_stall_suspicion(
    tel_tx: &mpsc::Sender<TelemetryMsg>,
    epoch: (NetworkGeneration, PolicyVersion),
    service_category: Option<&'static str>,
    strategy_name: Option<String>,
) {
    if let Some(cat) = service_category {
        let _ = tel_tx
            .send(TelemetryMsg::ServiceBoundaryStallSuspected {
                epoch,
                service_category: cat,
                strategy_name,
            })
            .await;
    }
}

pub(super) async fn emit_service_health_update(
    tel_tx: &mpsc::Sender<TelemetryMsg>,
    req: EmitServiceHealthInput,
) {
    if let Some(cat) = req.service_category {
        let _ = tel_tx
            .send(TelemetryMsg::ServiceHealthUpdate {
                epoch: req.epoch,
                service_category: cat,
                strategy_name: req.strategy_name,
                failed_explicit_strategy: req.failed_explicit_strategy,
                down_bytes: req.down_bytes,
                midstream_stall: req.midstream_stall,
                used_fallback: req.used_fallback,
                failure: req.failure,
            })
            .await;
    }
}

/// Only automatic routing hints can change without invalidating established flows.
/// Compare the rest of the complete profile so new policy fields fail closed.
pub(super) fn bindings_share_transport(
    a: Option<&bootfi_model::ResolvedDomainStrategy>,
    b: Option<&bootfi_model::ResolvedDomainStrategy>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.method == y.method && x.proxy_node_id == y.proxy_node_id,
        _ => false,
    }
}

pub(super) fn effective_proxy_transport(
    binding: Option<&bootfi_model::ResolvedDomainStrategy>,
) -> Option<(DomainStrategyMethod, &str)> {
    binding.and_then(|rb| {
        if matches!(
            rb.method,
            DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
        ) {
            rb.proxy_node_id.as_deref().map(|id| (rb.method, id))
        } else {
            None
        }
    })
}

pub(super) fn only_tuning_changed(previous: &ProfileConfig, next: &ProfileConfig) -> bool {
    if previous.revision != next.revision || previous.profile_id != next.profile_id {
        return false;
    }
    let mut normalized = next.clone();
    for (new, old) in normalized.nodes.iter_mut().zip(&previous.nodes) {
        if let (NodeKind::LocalCompat(a), NodeKind::LocalCompat(b)) = (&mut new.kind, &old.kind) {
            a.desync_mode = b.desync_mode;
            a.tcp_mss = b.tcp_mss;
            a.sni_strategy_map.clone_from(&b.sni_strategy_map);
            a.preferred_addresses.clone_from(&b.preferred_addresses);
            a.telegram_dc_ips.clone_from(&b.telegram_dc_ips);
        }
    }
    for (new, old) in normalized
        .domain_profiles
        .iter_mut()
        .zip(&previous.domain_profiles)
    {
        for (rule, original) in new.rules.iter_mut().zip(&old.rules) {
            if rule.action == DomainRouteAction::Auto {
                if !bindings_share_transport(
                    rule.resolved_binding.as_ref(),
                    original.resolved_binding.as_ref(),
                ) {
                    return false;
                }
                let all_hosts: std::collections::BTreeSet<&String> = rule
                    .resolved_by_host
                    .keys()
                    .chain(original.resolved_by_host.keys())
                    .collect();
                for host in all_hosts {
                    let nb = rule.resolved_by_host.get(host);
                    let ob = original.resolved_by_host.get(host);
                    if effective_proxy_transport(nb) != effective_proxy_transport(ob) {
                        return false;
                    }
                    if let (Some(n), Some(o)) = (nb, ob) {
                        if !bindings_share_transport(Some(n), Some(o)) {
                            return false;
                        }
                    }
                }
                rule.resolved_binding.clone_from(&original.resolved_binding);
                rule.resolved_by_host.clone_from(&original.resolved_by_host);
            }
        }
    }
    &normalized == previous
}

pub(super) fn is_strict_dns_config(dns_cfg: &DnsConfig) -> bool {
    matches!(
        dns_cfg,
        DnsConfig::DoH {
            fallback_mode: DnsFallbackMode::Strict,
            ..
        } | DnsConfig::DoT {
            fallback_mode: DnsFallbackMode::Strict,
            ..
        }
    )
}

pub(super) fn allow_os_dns_fallback(profile: &ProfileConfig) -> bool {
    !is_strict_dns_config(&profile.dns)
}

pub(super) fn warp_masque_sni(endpoint_host: &str) -> &str {
    let trimmed = endpoint_host.trim();
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        "consumer-masque.cloudflareclient.com"
    } else {
        trimmed
    }
}

pub(super) fn parse_plugin_desync_mode(raw: &str) -> Option<TcpDesyncMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(TcpDesyncMode::Auto),
        "split" => Some(TcpDesyncMode::Split),
        "raw_split" => Some(TcpDesyncMode::RawSplit),
        "raw_multisplit" | "raw_multi_split" => Some(TcpDesyncMode::RawMultiSplit),
        "mss_split" => Some(TcpDesyncMode::MssSplit),
        "disorder" => Some(TcpDesyncMode::Disorder),
        "disorder_tlsrec" => Some(TcpDesyncMode::DisorderTlsRec),
        "oob" => Some(TcpDesyncMode::Oob),
        "oob_tlsrec" => Some(TcpDesyncMode::OobTlsRec),
        "dis_oob" => Some(TcpDesyncMode::DisOob),
        "fake_ttl_whitelist" => Some(TcpDesyncMode::FakeTtlWhitelist),
        "hybrid_tlsrec_oob" => Some(TcpDesyncMode::HybridTlsRecOob),
        "hybrid_mss_oob" => Some(TcpDesyncMode::HybridMssOob),
        "hybrid_disorder_tlsrec" => Some(TcpDesyncMode::HybridDisorderTlsRec),
        "oob_multisplit" => Some(TcpDesyncMode::OobMultiSplit),
        "ttl2_disorder_mss" => Some(TcpDesyncMode::Ttl2DisorderMss),
        "ttl3_disorder_oob" => Some(TcpDesyncMode::Ttl3DisorderOob),
        "tlsrec_ver_fuzz" => Some(TcpDesyncMode::TlsRecVerFuzz),
        "sni_micro_ladder" => Some(TcpDesyncMode::SniMicroLadder),
        "hybrid_winclamp_oob" => Some(TcpDesyncMode::HybridWinClampOob),
        "split1_oob_sni" => Some(TcpDesyncMode::Split1OobSni),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) struct ResolveHostOpts {
    pub(super) allow_ipv6: bool,
    pub(super) prefer_ipv4: bool,
    pub(super) allow_os_fallback: bool,
    pub(super) allow_private_literal: bool,
}

pub(super) async fn resolve_host_port(
    host: &str,
    port: u16,
    opts: ResolveHostOpts,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<SocketAddr> {
    let ResolveHostOpts {
        allow_ipv6,
        prefer_ipv4,
        allow_os_fallback,
        allow_private_literal,
    } = opts;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_ipv6() && !allow_ipv6 {
            return None;
        }
        if is_private_or_lan_ip(ip)
            && !allow_private_literal
            && !bootfi_transport::wss_relay::allow_test_loopback(ip)
        {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }
    let addrs = bootfi_transport::wss_relay::resolve_relay_addrs_with_policy(
        host,
        port,
        allow_ipv6,
        timeout,
        protector,
        allow_os_fallback,
    )
    .await
    .ok()?;
    let mut first_v4 = None;
    let mut first_v6 = None;
    for sa in addrs {
        if sa.is_ipv4() && first_v4.is_none() {
            first_v4 = Some(sa);
        } else if sa.is_ipv6() && allow_ipv6 && first_v6.is_none() {
            first_v6 = Some(sa);
        }
    }
    if prefer_ipv4 {
        first_v4.or(first_v6)
    } else {
        first_v6.or(first_v4)
    }
}

pub(super) struct BootstrapResolveReq<'a> {
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) bootstrap_ips: &'a [String],
    pub(super) allow_ipv6: bool,
    pub(super) prefer_ipv4: bool,
    pub(super) timeout: Duration,
    pub(super) allow_system_bootstrap: bool,
}

pub(super) async fn resolve_bootstrap_candidates(
    req: BootstrapResolveReq<'_>,
    protector: &dyn SocketProtector,
) -> Vec<SocketAddr> {
    let BootstrapResolveReq {
        host,
        port,
        bootstrap_ips,
        allow_ipv6,
        prefer_ipv4,
        timeout,
        allow_system_bootstrap,
    } = req;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in bootstrap_ips {
        if let Ok(ip) = raw.parse::<IpAddr>() {
            if ip.is_ipv6() && !allow_ipv6 {
                continue;
            }
            let sa = SocketAddr::new(ip, port);
            if sa.is_ipv4() {
                v4.push(sa);
            } else {
                v6.push(sa);
            }
        }
    }
    let mut out = if prefer_ipv4 {
        v4.into_iter().chain(v6).collect::<Vec<_>>()
    } else {
        let mut combined = v4;
        combined.extend(v6);
        combined
    };
    if out.is_empty() {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if allow_ipv6 || ip.is_ipv4() {
                out.push(SocketAddr::new(ip, port));
            }
        } else if allow_system_bootstrap {
            if let Some(sa) = resolve_host_port(
                host,
                port,
                ResolveHostOpts {
                    allow_ipv6,
                    prefer_ipv4,
                    allow_os_fallback: allow_system_bootstrap,
                    allow_private_literal: false,
                },
                timeout,
                protector,
            )
            .await
            {
                out.push(sa);
            }
        }
    }
    out
}

pub(super) fn resolve_flow_domain_for_policy(
    domain_ip_cache: &DomainIpCache,
    proto: TransportProto,
    dst_ip: IpAddr,
    payload: &[u8],
    now_ms: u64,
) -> Option<String> {
    if proto == TransportProto::Udp {
        if let Some(sni) = bootfi_transport::extract_quic_initial_sni(payload) {
            domain_ip_cache.insert_single(dst_ip, &sni, 300, now_ms);
            return Some(sni);
        }
    }
    domain_ip_cache.lookup(dst_ip, now_ms)
}

#[cfg(test)]
pub(super) fn promote_inband_strategy(
    attempt_plan: &mut Vec<(Option<usize>, Option<DesyncStrategy>)>,
    inband: &crate::inband_orchestrator::InBandOrchestrator,
    host: &str,
    protocol: bootfi_model::IrProtocolContext,
    now_ms: u64,
    prefer_direct: bool,
    allow_tls_rec: bool,
) {
    let Some(active) = inband.active_strategy_for(host, protocol, now_ms) else {
        return;
    };
    let Some(strat) = bootfi_transport::parse_desync_strategy_name(&active.legacy_name) else {
        return;
    };
    if !allow_tls_rec && bootfi_transport::strategy_uses_tls_record_split(strat) {
        return;
    }
    let idx_opt = AUTO_CHAIN.iter().position(|&s| s == strat);
    attempt_plan.retain(|(_, s)| *s != Some(strat));
    let insert_at = if prefer_direct && !attempt_plan.is_empty() {
        1
    } else {
        0
    };
    attempt_plan.insert(insert_at, (idx_opt, Some(strat)));
    if attempt_plan.len() > 9 {
        if attempt_plan.last() == Some(&(None, None)) && attempt_plan.len() >= 2 {
            attempt_plan.remove(attempt_plan.len() - 2);
        } else {
            attempt_plan.pop();
        }
    }
}

#[cfg(test)]
pub(super) fn build_auto_attempt_plan(
    start_idx: usize,
    is_tls_hello: bool,
    allow_tls_rec: bool,
) -> Vec<(Option<usize>, Option<DesyncStrategy>)> {
    let is_eligible = |idx: usize| {
        allow_tls_rec || !bootfi_transport::strategy_uses_tls_record_split(AUTO_CHAIN[idx])
    };
    let normalized_start = start_idx % AUTO_CHAIN.len();
    let eligible_count = (0..AUTO_CHAIN.len()).filter(|&i| is_eligible(i)).count();
    let max_attempts = AUTO_CHAIN.len().min(9);
    let desync_slots = if is_tls_hello {
        (max_attempts - 1).min(eligible_count)
    } else {
        max_attempts.min(eligible_count)
    };
    let mut attempt_plan: Vec<(Option<usize>, Option<DesyncStrategy>)> =
        Vec::with_capacity(desync_slots + usize::from(is_tls_hello));
    if normalized_start == 0 {
        for (idx, strat) in AUTO_CHAIN.iter().enumerate() {
            if attempt_plan.len() >= desync_slots {
                break;
            }
            if is_eligible(idx) {
                attempt_plan.push((Some(idx), Some(*strat)));
            }
        }
    } else {
        if is_eligible(normalized_start) && attempt_plan.len() < desync_slots {
            attempt_plan.push((Some(normalized_start), Some(AUTO_CHAIN[normalized_start])));
        }
        for safe_idx in [0usize, 1usize] {
            if attempt_plan.len() < desync_slots
                && is_eligible(safe_idx)
                && !attempt_plan.iter().any(|(i, _)| *i == Some(safe_idx))
            {
                attempt_plan.push((Some(safe_idx), Some(AUTO_CHAIN[safe_idx])));
            }
        }
        for step in 1..AUTO_CHAIN.len() {
            if attempt_plan.len() >= desync_slots {
                break;
            }
            let cand_idx = (normalized_start + step) % AUTO_CHAIN.len();
            if is_eligible(cand_idx) && !attempt_plan.iter().any(|(i, _)| *i == Some(cand_idx)) {
                attempt_plan.push((Some(cand_idx), Some(AUTO_CHAIN[cand_idx])));
            }
        }
    }
    if is_tls_hello && attempt_plan.len() < max_attempts {
        attempt_plan.push((None, None));
    }
    attempt_plan
}
