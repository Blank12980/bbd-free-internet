use bootfi_model::{
    is_private_or_lan_ip, AppOwner, DomainRouteAction, DomainStrategyMethod, FailureClass, FlowKey,
    IpFamily, LocalCompatProfile, NetworkGeneration, NodeConfig, NodeId, NodeKind, PolicyVersion,
    ProfileConfig, QualityProfile, SecretBundle, SessionId, TransportProto,
};
use bootfi_policy::normalize_domain;
use bootfi_transport::{
    classify_sni_category, DesyncStrategyCache, ProxyTarget, SharedProtector, TelegramWsFailCache,
};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

use super::external_dial::ExternalDialArgs;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_tg_wa::InitialCompatArgs;
use super::types::*;

pub(super) struct DomainExecArgs<'a> {
    pub(super) profile: Arc<ProfileConfig>,
    pub(super) default_node: NodeConfig,
    pub(super) default_family: IpFamily,
    pub(super) owner: AppOwner,
    pub(super) flow_key: FlowKey,
    pub(super) dst_sa: SocketAddr,
    pub(super) dm: bootfi_policy::DomainMatch<'a>,
    pub(super) extracted_domain: Option<String>,
    pub(super) quality: QualityProfile,
    pub(super) started: Instant,
    pub(super) pre_up_bytes: u64,
    pub(super) client_done: bool,
    pub(super) initial: Vec<u8>,
    pub(super) has_ipv6: bool,
    pub(super) attempt_timeout: Duration,
    pub(super) needs_fix_nodes: HashSet<NodeId>,
    pub(super) extra_roots: Vec<Vec<u8>>,
    pub(super) secrets: SecretBundle,
    pub(super) allow_os_dns: bool,
    pub(super) protector: SharedProtector,
    pub(super) desync_cache: Arc<DesyncStrategyCache>,
    pub(super) tg_ws_cache: Arc<TelegramWsFailCache>,
    pub(super) gfe_cache: Arc<RuntimeVipFailover>,
    pub(super) pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    pub(super) plugin_registry: Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
    pub(super) wake: Arc<Notify>,
    pub(super) tel_tx: mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) ngen: NetworkGeneration,
    pub(super) pver: PolicyVersion,
    pub(super) now_ms: u64,
}

pub(super) async fn execute_domain_profile_match(args: DomainExecArgs<'_>) {
    let DomainExecArgs {
        profile,
        default_node,
        default_family,
        owner,
        flow_key,
        dst_sa,
        dm,
        extracted_domain,
        quality,
        started,
        pre_up_bytes,
        client_done,
        initial,
        has_ipv6,
        attempt_timeout,
        needs_fix_nodes,
        extra_roots,
        secrets,
        allow_os_dns,
        protector,
        desync_cache,
        tg_ws_cache,
        gfe_cache,
        pool_caches,
        plugin_registry,
        mut to_upstream_rx,
        from_upstream_tx,
        wake,
        tel_tx,
        sid,
        ngen,
        pver,
        now_ms,
    } = args;
    let _ = (now_ms, allow_os_dns, &pool_caches, &plugin_registry);
    // Resolve effective node, desync compat, or Smart DNS execution.
    let base_compat = match &default_node.kind {
        NodeKind::LocalCompat(c) => c.clone(),
        _ => profile
            .nodes
            .iter()
            .filter(|n| n.enabled)
            .find_map(|n| match &n.kind {
                NodeKind::LocalCompat(c) => Some(c.clone()),
                _ => None,
            })
            .unwrap_or_default(),
    };

    let mut target_node_id: Option<&str> = None;
    let mut compat_override: Option<LocalCompatProfile> = None;
    let mut stacked = StackedBindingOverrides::default();
    let mut effective_dst_sa = dst_sa;
    let domain_rule_id = Some(dm.rule.id.clone());
    let owner_pkg = match &owner {
        AppOwner::Known { package_name, .. } => Some(package_name.clone()),
        _ => None,
    };

    // A healthy exact-host result must not inherit another role's TCP workaround.
    // Never replace a policy-selected external node or manually configured action.
    let verified_local = matches!(default_node.kind, NodeKind::LocalCompat(_))
        && matches!(dm.rule.action, DomainRouteAction::Auto)
        && extracted_domain.as_deref().is_some_and(|host| {
            let nh = normalize_domain(host);
            dm.rule
                .resolved_by_host
                .iter()
                .find(|(k, _)| normalize_domain(k) == nh)
                .is_some_and(|(_, rb)| {
                    rb.method == DomainStrategyMethod::Direct
                        && rb.root_cause == bootfi_model::BlockRootCause::None
                })
        });
    match &dm.rule.action {
        DomainRouteAction::Direct => {
            let direct_node = NodeConfig {
                id: "direct".to_string(),
                name: "Direct".to_string(),
                enabled: true,
                priority: 100,
                kind: NodeKind::Direct,
            };
            let direct_dst = dm
                .binding
                .and_then(|rb| {
                    validated_edge_override(
                        rb.edge_ip_override.as_deref(),
                        rb.edge_port_override,
                        dst_sa,
                    )
                })
                .unwrap_or(dst_sa);
            if let Err(fc) = send_initial_and_pump_node(InitialPumpNodeArgs {
                dial: ExternalDialArgs {
                    node: &direct_node,
                    target: &ProxyTarget::SocketAddr(direct_dst),
                    eff_family: default_family,
                    has_ipv6,
                    secrets: &secrets,
                    extra_roots: &extra_roots,
                    attempt_timeout,
                    protector: &protector,
                    gfe_domain_hint: extracted_domain.as_deref(),
                    gfe_cache: &gfe_cache,
                    stacked: &stacked,
                    ngen,
                },
                initial: &initial,
                client_done,
                pre_up_bytes,
                started,
                to_upstream_rx: &mut to_upstream_rx,
                from_upstream_tx: &from_upstream_tx,
                wake: &wake,
                tel_tx: &tel_tx,
                sid,
                pver,
                quality,
            })
            .await
            {
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: direct_node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: default_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(fc),
                    })
                    .await;
            }
            return;
        }
        DomainRouteAction::Node { node_id } => {
            target_node_id = Some(node_id.as_str());
        }
        DomainRouteAction::DpiDesync { mode } => {
            let mut c = base_compat.clone();
            c.desync_mode = *mode;
            if let Some(host) = extracted_domain.as_deref() {
                c.sni_strategy_map.insert(normalize_domain(host), *mode);
            }
            compat_override = Some(c);
        }
        DomainRouteAction::SmartDns { desync_mode, .. } => {
            if let Some(edge_sa) = dm.binding.and_then(|rb| {
                validated_edge_override(
                    rb.edge_ip_override.as_deref(),
                    rb.edge_port_override,
                    dst_sa,
                )
            }) {
                effective_dst_sa = edge_sa;
            }
            let dmode = (*desync_mode).or_else(|| dm.binding.and_then(|rb| rb.desync_mode));
            if let Some(m) = dmode {
                let mut c = base_compat.clone();
                c.desync_mode = m;
                if let Some(host) = extracted_domain.as_deref() {
                    c.sni_strategy_map.insert(normalize_domain(host), m);
                }
                compat_override = Some(c);
            }
        }
        DomainRouteAction::Auto => {
            if let Some(rb) = dm.binding {
                let edge_ov = validated_edge_override(
                    rb.edge_ip_override.as_deref(),
                    rb.edge_port_override,
                    dst_sa,
                );
                match rb.method {
                    DomainStrategyMethod::Direct if verified_local => {
                        if let Some(edge_sa) = edge_ov {
                            effective_dst_sa = edge_sa;
                        }
                        compat_override = Some(base_compat.clone());
                    }
                    DomainStrategyMethod::Direct => {
                        if let Some(edge_sa) = edge_ov {
                            effective_dst_sa = edge_sa;
                        }
                    }
                    DomainStrategyMethod::DpiDesync | DomainStrategyMethod::SmartDnsWithDesync => {
                        if let Some(edge_sa) = edge_ov {
                            effective_dst_sa = edge_sa;
                        }
                        let mut c = base_compat.clone();
                        if let Some(m) = rb.desync_mode {
                            c.desync_mode = m;
                            // Override any stale category/host key so host-scoped repairs take effect.
                            if let Some(host) = extracted_domain.as_deref() {
                                let nh = normalize_domain(host);
                                let cat = classify_sni_category(&nh);
                                c.sni_strategy_map.remove(cat);
                                c.sni_strategy_map.insert(nh, m);
                            }
                        }
                        if let Some(mss) = rb.tcp_mss {
                            c.tcp_mss = Some(mss);
                        }
                        compat_override = Some(c);
                    }
                    DomainStrategyMethod::TelegramWs => {
                        let mut c = base_compat.clone();
                        c.telegram_ws_bridge = true;
                        compat_override = Some(c);
                    }
                    DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay => {
                        target_node_id = rb.proxy_node_id.as_deref();
                        stacked.outer_desync = rb.outer_desync_mode;
                        let proxy_default_port = profile
                            .nodes
                            .iter()
                            .find(|n| n.enabled && Some(n.id.as_str()) == target_node_id)
                            .and_then(node_configured_port)
                            .unwrap_or(443);
                        stacked.edge_override = rb
                            .edge_ip_override
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .and_then(|s| s.parse::<IpAddr>().ok())
                            .filter(|ip| !is_private_or_lan_ip(*ip))
                            .map(|ip| {
                                SocketAddr::new(
                                    ip,
                                    rb.edge_port_override
                                        .filter(|&p| p > 0)
                                        .unwrap_or(proxy_default_port),
                                )
                            });
                    }
                    DomainStrategyMethod::SmartDns => {
                        if let Some(edge_sa) = edge_ov {
                            effective_dst_sa = edge_sa;
                        }
                    }
                }
            } else if dm.rule.telegram_ws_bridge {
                let mut c = base_compat.clone();
                c.telegram_ws_bridge = true;
                compat_override = Some(c);
            }
        }
        DomainRouteAction::Block => unreachable!(),
    }

    // A) Proxy / WSS Relay selected by domain rule
    if let Some(nid) = target_node_id {
        if needs_fix_nodes.contains(nid) {
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: nid.to_string(),
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: default_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: pre_up_bytes,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: Some(FailureClass::NodeUnavailable),
                })
                .await;
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            return;
        }
        if let Some(bound_node) = profile.nodes.iter().find(|n| n.id == nid && n.enabled) {
            if let NodeKind::LocalCompat(ref c) = bound_node.kind {
                continue_local_compat_tcp_with_initial(InitialCompatArgs {
                    node: bound_node.clone(),
                    compat: c.clone(),
                    eff_family: default_family,
                    dst_sa: effective_dst_sa,
                    app_pkg: owner_pkg,
                    domain_rule_id,
                    resolved_domain: extracted_domain.clone(),
                    prefer_direct: verified_local,
                    quality,
                    attempt_timeout,
                    started,
                    pre_up_bytes,
                    client_done,
                    initial,
                    extra_roots,
                    protector,
                    desync_cache,
                    tg_ws_cache,
                    gfe_cache,
                    to_upstream_rx,
                    from_upstream_tx,
                    wake,
                    tel_tx,
                    sid,
                    ngen,
                    pver,
                })
                .await;
                return;
            }
            let proxy_target = match extracted_domain.as_deref() {
                Some(dom)
                    if !matches!(
                        bound_node.kind,
                        NodeKind::Direct
                            | NodeKind::LocalCompat(_)
                            | NodeKind::WireGuard(_)
                            | NodeKind::Warp(_)
                    ) =>
                {
                    ProxyTarget::Domain {
                        host: dom.to_string(),
                        port: flow_key.dst_port,
                    }
                }
                _ => ProxyTarget::SocketAddr(dst_sa),
            };
            if let Err(fc) = send_initial_and_pump_node(InitialPumpNodeArgs {
                dial: ExternalDialArgs {
                    node: bound_node,
                    target: &proxy_target,
                    eff_family: default_family,
                    has_ipv6,
                    secrets: &secrets,
                    extra_roots: &extra_roots,
                    attempt_timeout,
                    protector: &protector,
                    gfe_domain_hint: extracted_domain.as_deref(),
                    gfe_cache: &gfe_cache,
                    stacked: &stacked,
                    ngen,
                },
                initial: &initial,
                client_done,
                pre_up_bytes,
                started,
                to_upstream_rx: &mut to_upstream_rx,
                from_upstream_tx: &from_upstream_tx,
                wake: &wake,
                tel_tx: &tel_tx,
                sid,
                pver,
                quality,
            })
            .await
            {
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: bound_node.id.clone(),
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: default_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(fc),
                    })
                    .await;
            }
            return;
        }
        // Explicit DomainRouteAction::Node missing/disabled -> fail closed instead of leaking.
        if matches!(dm.rule.action, DomainRouteAction::Node { .. }) {
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            return;
        }
    }

    // B) Domain rule requested DPI Desync or Telegram WS
    if let Some(c) = compat_override {
        continue_local_compat_tcp_with_initial(InitialCompatArgs {
            node: default_node,
            compat: c,
            eff_family: default_family,
            dst_sa: effective_dst_sa,
            app_pkg: owner_pkg,
            domain_rule_id,
            resolved_domain: extracted_domain.clone(),
            prefer_direct: verified_local,
            quality,
            attempt_timeout,
            started,
            pre_up_bytes,
            client_done,
            initial,
            extra_roots,
            protector,
            desync_cache,
            tg_ws_cache,
            gfe_cache,
            to_upstream_rx,
            from_upstream_tx,
            wake,
            tel_tx,
            sid,
            ngen,
            pver,
        })
        .await;
    }
}
