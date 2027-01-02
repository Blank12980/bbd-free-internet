use bootfi_model::{
    AppOwner, DnsBackupEndpoint, DnsConfig, DnsFallbackMode, DnsRuntimeStatus, DomainDnsPolicy,
    DomainRouteAction, DomainStrategyMethod, LocalCompatProfile, NetworkGeneration, NodeConfig,
    NodeId, NodeKind, PolicyVersion, ProfileConfig, SecretBundle,
};
use bootfi_policy::{normalize_domain, resolve_precedence_for_flow, PrecedenceWinner};
use bootfi_transport::{
    build_dns_error_response, dns_response_rcode, extract_dns_min_ttl, has_dns_rebinding_answer,
    resolve_dns_doh, resolve_dns_doh_desync, DnsCacheKey, IsolatedDnsCache, SharedProtector,
    TlsClientProfile, TransportError,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::caches::*;
use super::dns_resolve_node::*;

pub(super) fn resolve_dns_plan_for_owner_parts(
    profile: &ProfileConfig,
    owner: &AppOwner,
    qname: &str,
    dns_dst_ip: IpAddr,
    default_node: &NodeConfig,
) -> (NodeConfig, DnsOverridePlan) {
    let has_domain_profiles = profile.domain_profiles.iter().any(|p| p.enabled);
    let has_app_dns_override = profile.app_rules.values().any(|r| r.dns_override.is_some());
    if !has_domain_profiles && !has_app_dns_override {
        return (default_node.clone(), DnsOverridePlan::None);
    }
    let find_enabled_node = |nid: &str| -> Option<NodeConfig> {
        profile
            .nodes
            .iter()
            .find(|n| n.id == nid && n.enabled)
            .cloned()
    };

    match resolve_precedence_for_flow(profile, owner, Some(qname), dns_dst_ip) {
        PrecedenceWinner::AppRule { rule, .. } => {
            if let Some(ref dns_ov) = rule.dns_override {
                return (
                    default_node.clone(),
                    DnsOverridePlan::ExplicitDns(Box::new(dns_ov.clone())),
                );
            }
            (default_node.clone(), DnsOverridePlan::None)
        }
        PrecedenceWinner::DomainProfile(dm) => {
            let effective_node = match &dm.rule.action {
                DomainRouteAction::Node { node_id } => {
                    find_enabled_node(node_id).unwrap_or_else(|| default_node.clone())
                }
                DomainRouteAction::Auto => dm
                    .binding
                    .filter(|rb| {
                        matches!(
                            rb.method,
                            DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
                        )
                    })
                    .and_then(|rb| rb.proxy_node_id.as_deref())
                    .and_then(find_enabled_node)
                    .unwrap_or_else(|| default_node.clone()),
                _ => default_node.clone(),
            };

            match &dm.rule.dns_policy {
                DomainDnsPolicy::Auto | DomainDnsPolicy::SmartDns { .. } => {
                    (effective_node, DnsOverridePlan::None)
                }
                DomainDnsPolicy::CleanDoh => {
                    if matches!(
                        profile.dns,
                        DnsConfig::PlainUdp { .. } | DnsConfig::SystemTunnel
                    ) {
                        let clean = DnsConfig::DoH {
                            url: "https://dns.quad9.net/dns-query".to_string(),
                            bootstrap_ips: vec![
                                "9.9.9.9".to_string(),
                                "149.112.112.112".to_string(),
                            ],
                            fallback_mode: DnsFallbackMode::Balanced,
                            backup_doh: bootfi_model::default_backup_doh_endpoints(),
                            allow_plain_udp_fallback: false,
                        };
                        (
                            effective_node,
                            DnsOverridePlan::ExplicitDns(Box::new(clean)),
                        )
                    } else {
                        (effective_node, DnsOverridePlan::None)
                    }
                }
                DomainDnsPolicy::CustomDoh { url, bootstrap_ips } => {
                    let cfg = DnsConfig::DoH {
                        url: url.clone(),
                        bootstrap_ips: bootstrap_ips.clone(),
                        fallback_mode: DnsFallbackMode::Balanced,
                        backup_doh: Vec::new(),
                        allow_plain_udp_fallback: false,
                    };
                    (effective_node, DnsOverridePlan::ExplicitDns(Box::new(cfg)))
                }
                DomainDnsPolicy::CustomDot {
                    host,
                    port,
                    bootstrap_ips,
                } => {
                    let cfg = DnsConfig::DoT {
                        host: host.clone(),
                        port: *port,
                        bootstrap_ips: bootstrap_ips.clone(),
                        fallback_mode: DnsFallbackMode::Balanced,
                        backup_doh: Vec::new(),
                        allow_plain_udp_fallback: false,
                    };
                    (effective_node, DnsOverridePlan::ExplicitDns(Box::new(cfg)))
                }
                DomainDnsPolicy::SystemTunnel => (
                    effective_node,
                    DnsOverridePlan::ExplicitDns(Box::new(DnsConfig::SystemTunnel)),
                ),
            }
        }
        PrecedenceWinner::SafetyBlock(_) | PrecedenceWinner::DefaultRule(_) => {
            (default_node.clone(), DnsOverridePlan::None)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DnsPlanStep {
    DoH {
        host: String,
        port: u16,
        path: String,
        bootstrap_ips: Vec<String>,
        is_backup: bool,
        allow_system_bootstrap: bool,
    },
    DoT {
        host: String,
        port: u16,
        bootstrap_ips: Vec<String>,
        allow_system_bootstrap: bool,
    },
    PlainUdp {
        server: SocketAddr,
        is_backup: bool,
    },
}

pub(super) fn push_backup_doh_steps(
    plan: &mut Vec<DnsPlanStep>,
    backup_doh: &[DnsBackupEndpoint],
    primary_url_or_host: &str,
) {
    for ep in backup_doh {
        let (bhost, bport, bpath) = parse_doh_url(&ep.url);
        if bhost.eq_ignore_ascii_case(primary_url_or_host)
            || ep.url.eq_ignore_ascii_case(primary_url_or_host)
        {
            continue;
        }
        plan.push(DnsPlanStep::DoH {
            host: bhost.to_string(),
            port: bport,
            path: bpath.to_string(),
            bootstrap_ips: ep.bootstrap_ips.clone(),
            is_backup: true,
            allow_system_bootstrap: false,
        });
    }
}

/// Pure ordered attempt planner implementing B06 / D5 isolation rules.
pub(super) fn build_dns_attempt_plan(
    dns_cfg: &DnsConfig,
    fallback_dns: SocketAddr,
    allow_plain_for_node: bool,
) -> Vec<DnsPlanStep> {
    let mut plan = Vec::new();
    match dns_cfg {
        DnsConfig::DoH {
            url,
            bootstrap_ips,
            fallback_mode,
            backup_doh,
            allow_plain_udp_fallback,
        } => {
            let (host, port, path) = parse_doh_url(url);
            let allow_sys = *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node;
            plan.push(DnsPlanStep::DoH {
                host: host.to_string(),
                port,
                path: path.to_string(),
                bootstrap_ips: bootstrap_ips.clone(),
                is_backup: false,
                allow_system_bootstrap: allow_sys,
            });
            if *fallback_mode != DnsFallbackMode::Strict {
                push_backup_doh_steps(&mut plan, backup_doh, url);
            }
            if *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node
            {
                plan.push(DnsPlanStep::PlainUdp {
                    server: fallback_dns,
                    is_backup: true,
                });
            }
        }
        DnsConfig::DoT {
            host,
            port,
            bootstrap_ips,
            fallback_mode,
            backup_doh,
            allow_plain_udp_fallback,
        } => {
            let allow_sys = *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node;
            plan.push(DnsPlanStep::DoT {
                host: host.clone(),
                port: *port,
                bootstrap_ips: bootstrap_ips.clone(),
                allow_system_bootstrap: allow_sys,
            });
            if *fallback_mode != DnsFallbackMode::Strict {
                push_backup_doh_steps(&mut plan, backup_doh, host);
            }
            if *fallback_mode == DnsFallbackMode::MaxAvailability
                && *allow_plain_udp_fallback
                && allow_plain_for_node
            {
                plan.push(DnsPlanStep::PlainUdp {
                    server: fallback_dns,
                    is_backup: true,
                });
            }
        }
        DnsConfig::PlainUdp { servers } => {
            let sa = servers
                .first()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, 53))
                .unwrap_or(fallback_dns);
            plan.push(DnsPlanStep::PlainUdp {
                server: sa,
                is_backup: false,
            });
        }
        DnsConfig::SystemTunnel => {
            plan.push(DnsPlanStep::PlainUdp {
                server: fallback_dns,
                is_backup: false,
            });
        }
    }
    plan
}

pub(super) struct DnsResolutionOutcome {
    pub(super) result: Result<Vec<u8>, TransportError>,
    pub(super) transport: &'static str,
    pub(super) provider_label: String,
    pub(super) using_fallback: bool,
    pub(super) fallback_reason: Option<String>,
}

pub(super) struct DohTarget<'a> {
    pub(super) addr: SocketAddr,
    pub(super) host: &'a str,
    pub(super) path: &'a str,
}

pub(super) async fn try_single_doh_endpoint(
    target: DohTarget<'_>,
    query: &[u8],
    tls: &TlsClientProfile,
    local_compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn bootfi_transport::SocketProtector,
    doh_pool: Option<&bootfi_transport::DohConnectionPool>,
) -> (Result<Vec<u8>, TransportError>, bool) {
    let primary_res = match doh_pool {
        Some(pool) => {
            pool.resolve_doh(
                target.addr,
                target.host,
                target.path,
                query,
                tls,
                None,
                timeout,
                protector,
            )
            .await
        }
        None => {
            resolve_dns_doh(
                target.addr,
                target.host,
                target.path,
                query,
                tls,
                timeout,
                protector,
            )
            .await
        }
    };
    match primary_res {
        Ok(resp) => (Ok(resp), false),
        Err(err @ TransportError::TlsCert(_)) => (Err(err), false),
        Err(err) => {
            let is_conn_refused = matches!(
                &err,
                TransportError::Io(io_err) if io_err.kind() == std::io::ErrorKind::ConnectionRefused
            );
            if !is_conn_refused {
                let desync_timeout = timeout.min(Duration::from_millis(1000));
                let desync_res = match doh_pool {
                    Some(pool) => {
                        pool.resolve_doh(
                            target.addr,
                            target.host,
                            target.path,
                            query,
                            tls,
                            Some(local_compat),
                            desync_timeout,
                            protector,
                        )
                        .await
                    }
                    None => {
                        resolve_dns_doh_desync(
                            bootfi_transport::DohDesyncQuery {
                                server: target.addr,
                                host_header: target.host,
                                path: target.path,
                                query,
                                tls_profile: tls,
                                compat: local_compat,
                                timeout: desync_timeout,
                            },
                            protector,
                        )
                        .await
                    }
                };
                match desync_res {
                    Ok(resp) => (Ok(resp), true),
                    Err(e2) => (Err(e2), true),
                }
            } else {
                (Err(err), false)
            }
        }
    }
}

pub(super) fn dns_transport_label(cfg: &DnsConfig) -> (&'static str, String) {
    match cfg {
        DnsConfig::SystemTunnel => ("system_tunnel", "system".to_string()),
        DnsConfig::DoH { url, .. } => ("doh", parse_doh_url(url).0.to_string()),
        DnsConfig::DoT { host, .. } => ("dot", host.clone()),
        DnsConfig::PlainUdp { servers } => (
            "plain_udp",
            servers
                .first()
                .cloned()
                .unwrap_or_else(|| "system".to_string()),
        ),
    }
}

pub(super) struct NodeDnsResolveArgs<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) dns_cfg: &'a DnsConfig,
    pub(super) query: &'a [u8],
    pub(super) fallback_dns: SocketAddr,
    pub(super) secrets: &'a SecretBundle,
    pub(super) timeout: Duration,
    pub(super) extra_roots: &'a [Vec<u8>],
    pub(super) net_gen: NetworkGeneration,
    pub(super) policy_ver: PolicyVersion,
    pub(super) doh_cache: &'a DohWinnerCache,
    pub(super) doh_pool: Option<&'a Arc<bootfi_transport::DohConnectionPool>>,
    pub(super) pool_caches:
        &'a Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    pub(super) plugin_registry: &'a Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) live_epoch: &'a AtomicU64,
    pub(super) expected_epoch: u64,
    pub(super) allow_ipv6: bool,
    pub(super) protector: SharedProtector,
}

pub(super) async fn resolve_dns_for_plan(
    _plan: &DnsOverridePlan,
    args: NodeDnsResolveArgs<'_>,
) -> DnsResolutionOutcome {
    resolve_dns_over_node_checked_with_plugins(args).await
}

pub(super) fn find_preferred_addresses<'a>(
    profile: &'a ProfileConfig,
    node: &'a NodeConfig,
    qname: &str,
) -> Option<&'a [IpAddr]> {
    let key = normalize_domain(qname);
    if let NodeKind::LocalCompat(compat) = &node.kind {
        return compat.preferred_addresses.get(&key).map(Vec::as_slice);
    }
    if matches!(node.kind, NodeKind::Direct) {
        let mut compat_nodes: Vec<&NodeConfig> = profile
            .nodes
            .iter()
            .filter(|n| n.enabled && matches!(n.kind, NodeKind::LocalCompat(_)))
            .collect();
        compat_nodes.sort_by_key(|n| n.priority);
        for n in compat_nodes {
            if let NodeKind::LocalCompat(c) = &n.kind {
                if let Some(order) = c.preferred_addresses.get(&key) {
                    return Some(order.as_slice());
                }
            }
        }
    }
    None
}

pub(super) fn prioritize_dns_response_with_profile(
    profile: &ProfileConfig,
    node: &NodeConfig,
    qname: &str,
    outcome: &mut DnsResolutionOutcome,
) {
    if let Ok(resp) = &mut outcome.result {
        if let Some(order) = find_preferred_addresses(profile, node, qname) {
            if bootfi_transport::order_verified_answers(resp, qname, order).is_none() {
                tracing::debug!("DNS response not eligible for address ordering");
            }
        }
    }
}

#[allow(dead_code)]
pub(super) fn prioritize_dns_response(
    node: &NodeConfig,
    qname: &str,
    outcome: &mut DnsResolutionOutcome,
) {
    if let (NodeKind::LocalCompat(compat), Ok(resp)) = (&node.kind, &mut outcome.result) {
        if let Some(order) = compat.preferred_addresses.get(&normalize_domain(qname)) {
            if bootfi_transport::order_verified_answers(resp, qname, order).is_none() {
                tracing::debug!("DNS response not eligible for address ordering");
            }
        }
    }
}

pub(super) struct FinalizeDnsReplyArgs<'a> {
    pub(super) query: &'a [u8],
    pub(super) qname: &'a str,
    pub(super) outcome: DnsResolutionOutcome,
    pub(super) cache_key: DnsCacheKey,
    pub(super) cache: &'a IsolatedDnsCache,
    pub(super) domain_ip_cache: &'a DomainIpCache,
    pub(super) status_slot: &'a Mutex<Option<DnsRuntimeStatus>>,
    pub(super) live_epoch: &'a AtomicU64,
    pub(super) expected_epoch: u64,
    pub(super) policy_version: PolicyVersion,
    pub(super) block_rebinding: bool,
    pub(super) now_ms: u64,
}

pub(super) fn finalize_dns_reply(args: FinalizeDnsReplyArgs<'_>) -> (Vec<u8>, bool) {
    let FinalizeDnsReplyArgs {
        query,
        qname,
        outcome,
        cache_key,
        cache,
        domain_ip_cache,
        status_slot,
        live_epoch,
        expected_epoch,
        policy_version,
        block_rebinding,
        now_ms,
    } = args;
    let context_still_valid = live_epoch.load(Ordering::Acquire) == expected_epoch;
    match outcome.result {
        Ok(resp) => {
            if block_rebinding && has_dns_rebinding_answer(&resp, qname) {
                if context_still_valid {
                    *status_slot.lock() = Some(DnsRuntimeStatus {
                        transport: outcome.transport.to_string(),
                        provider_label: outcome.provider_label,
                        using_fallback: outcome.using_fallback,
                        fallback_reason: outcome.fallback_reason,
                        last_success_ms: None,
                        last_error_code: Some("dns_rebinding_blocked".to_string()),
                        policy_version,
                    });
                }
                return (build_dns_error_response(query, 5).unwrap_or_default(), true);
            }
            if context_still_valid {
                if dns_response_rcode(&resp) == Some(0) {
                    let raw_ttl = extract_dns_min_ttl(&resp).unwrap_or(60).min(300);
                    cache.insert(cache_key, resp.clone(), raw_ttl, now_ms);
                    domain_ip_cache.insert_answers(qname, &resp, now_ms);
                }
                *status_slot.lock() = Some(DnsRuntimeStatus {
                    transport: outcome.transport.to_string(),
                    provider_label: outcome.provider_label,
                    using_fallback: outcome.using_fallback,
                    fallback_reason: outcome.fallback_reason,
                    last_success_ms: Some(now_ms),
                    last_error_code: None,
                    policy_version,
                });
            }
            (resp, false)
        }
        Err(err) => {
            if context_still_valid {
                let err_code = match err {
                    TransportError::TlsCert(_) => "tls_cert_error".to_string(),
                    TransportError::InvalidConfig(ref m) if m.contains("bootstrap") => {
                        "strict_dns_missing_bootstrap".to_string()
                    }
                    TransportError::Timeout(_) => "dns_timeout".to_string(),
                    _ => format!("{:?}", err.failure_class()).to_ascii_lowercase(),
                };
                *status_slot.lock() = Some(DnsRuntimeStatus {
                    transport: outcome.transport.to_string(),
                    provider_label: outcome.provider_label,
                    using_fallback: outcome.using_fallback,
                    fallback_reason: outcome.fallback_reason,
                    last_success_ms: None,
                    last_error_code: Some(err_code),
                    policy_version,
                });
            }
            (build_dns_error_response(query, 2).unwrap_or_default(), true)
        }
    }
}
