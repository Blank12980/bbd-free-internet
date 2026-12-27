use bootfi_model::{
    AppOwner, DomainRouteAction, FailureClass, FlowKey, IpFamily, NodeConfig, NodeHealthState,
    NodeId, NodeKind, QualityProfile, TransportProto,
};
use bootfi_policy::{resolve_precedence_for_flow, PrecedenceWinner};
use bootfi_transport::{extract_tls_sni_host, ProxyTarget};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::caches::*;
use super::external_dial::*;
use super::health_and_policy::*;
use super::pumps::*;
use super::state::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_tg_wa::InitialCompatArgs;
use super::tcp_domain_exec::*;
use super::types::*;

pub(super) struct DomainFlowArgs {
    pub(super) flow_key: FlowKey,
    pub(super) owner: AppOwner,
    pub(super) cached_domain: Option<String>,
    pub(super) candidates: Vec<(NodeConfig, IpFamily)>,
    pub(super) quality: QualityProfile,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
    pub(super) now_ms: u64,
}

impl SessionState {
    pub(super) fn spawn_domain_aware_tcp_flow(&self, args: DomainFlowArgs) {
        let DomainFlowArgs {
            flow_key,
            owner,
            cached_domain,
            candidates,
            quality,
            mut to_upstream_rx,
            from_upstream_tx,
            now_ms,
        } = args;
        let profile = Arc::clone(&self.profile);
        let protector = Arc::clone(&self.protector);
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let has_ipv6 = self.network.has_ipv6;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let tel_tx = self.telemetry_tx.clone();
        let wake = Arc::clone(&self.netstack_wake);
        let desync_cache = Arc::clone(&self.desync_cache);
        let tg_ws_cache = Arc::clone(&self.tg_ws_cache);
        let gfe_cache = Arc::clone(&self.gfe_cache);
        let pool_caches = Arc::clone(&self.proxy_pool_caches);
        let plugin_registry = Arc::clone(&self.plugin_registry);
        let allow_os_dns = allow_os_dns_fallback(&self.profile);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let needs_fix_nodes: HashSet<NodeId> = self
            .profile
            .nodes
            .iter()
            .filter(|n| {
                matches!(
                    self.route_engine.node_health(&n.id),
                    Some(NodeHealthState::NeedsFix { .. })
                )
            })
            .map(|n| n.id.clone())
            .collect();
        let sid = self.session_id;
        let ngen = self.network.generation;
        let pver = self.policy_version;
        let mapped_ip = self
            .connect_addr_map
            .get(&flow_key.dst_ip)
            .copied()
            .unwrap_or(flow_key.dst_ip);
        let dst_sa = SocketAddr::new(mapped_ip, flow_key.dst_port);

        tokio::spawn(async move {
            let attempt_timeout = timeout.min(Duration::from_secs(4));
            let started = Instant::now();
            let mut pre_up_bytes = 0u64;
            let mut client_done = false;
            let default_node = candidates
                .first()
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| NodeConfig {
                    id: "direct".to_string(),
                    name: "Direct".to_string(),
                    enabled: true,
                    priority: 100,
                    kind: NodeKind::Direct,
                });
            let default_family = candidates
                .first()
                .map(|(_, f)| *f)
                .unwrap_or_else(|| flow_key.ip_family());

            // Mirror run_local_compat_tcp_flow's 300ms wait so server-speaks-first protocols never stall.
            let first_chunk = tokio::select! {
                _ = from_upstream_tx.closed() => {
                    let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
                        node_id: default_node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: default_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: 0,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(FailureClass::ClientCancelled),
                    }).await;
                    return;
                }
                res = tokio::time::timeout(Duration::from_millis(300), to_upstream_rx.recv()) => res,
            };

            let mut initial = match first_chunk {
                Ok(Some(data)) if !data.is_empty() => {
                    pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
                    data
                }
                Ok(Some(_)) | Ok(None) => {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: default_node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: default_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: 0,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::ClientCancelled),
                        })
                        .await;
                    return;
                }
                Err(_) => {
                    // Server-speaks-first protocol: verify domain/safety rules before connecting via default node.
                    match resolve_precedence_for_flow(
                        &profile,
                        &owner,
                        cached_domain.as_deref(),
                        dst_sa.ip(),
                    ) {
                        PrecedenceWinner::SafetyBlock(_) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::PolicyDenied),
                                })
                                .await;
                            return;
                        }
                        PrecedenceWinner::DomainProfile(dm)
                            if matches!(dm.rule.action, DomainRouteAction::Block) =>
                        {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::PolicyDenied),
                                })
                                .await;
                            return;
                        }
                        _ => {}
                    }
                    // Server-speaks-first protocol: connect straight via default primary node.
                    match connect_external_or_direct(ExternalDialArgs {
                        node: &default_node,
                        target: &ProxyTarget::SocketAddr(dst_sa),
                        eff_family: default_family,
                        has_ipv6,
                        secrets: &secrets,
                        extra_roots: &extra_roots,
                        attempt_timeout,
                        protector: &protector,
                        gfe_domain_hint: cached_domain.as_deref(),
                        gfe_cache: &gfe_cache,
                        stacked: &StackedBindingOverrides::default(),
                        ngen,
                    })
                    .await
                    {
                        Ok(mut s) => {
                            let rtt = started.elapsed().as_millis() as u32;
                            let (up_b, down_b, failure) = pump_generic_stream(
                                s.as_mut(),
                                &mut to_upstream_rx,
                                &from_upstream_tx,
                                &wake,
                            )
                            .await;
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: Some(rtt),
                                    jitter_ms: None,
                                    up_bytes: up_b,
                                    down_bytes: down_b,
                                    is_one_way: false,
                                    failure,
                                })
                                .await;
                        }
                        Err(e) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: default_node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: default_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(e.failure_class()),
                                })
                                .await;
                        }
                    }
                    return;
                }
            };

            collect_tls_client_hello_tail(
                &mut initial,
                &mut to_upstream_rx,
                &mut pre_up_bytes,
                &mut client_done,
            )
            .await;
            collect_whatsapp_noise_handshake_tail(
                &mut initial,
                &mut to_upstream_rx,
                &mut pre_up_bytes,
                &mut client_done,
            )
            .await;

            let tls_sni = extract_tls_sni_host(&initial);
            let http_host = if tls_sni.is_none() {
                extract_http_host_header(&initial)
            } else {
                None
            };
            if gfe_cache.site_tracker.is_enabled() {
                let tracked = tls_sni
                    .as_deref()
                    .map(|h| (h, "tls_sni"))
                    .or_else(|| http_host.as_deref().map(|h| (h, "http_host")))
                    .or_else(|| cached_domain.as_deref().map(|h| (h, "dns")));
                if let Some((host, src)) = tracked {
                    let pkg_opt = match &owner {
                        AppOwner::Known { package_name, .. } => Some(package_name.as_str()),
                        _ => None,
                    };
                    let wall_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(now_ms);
                    gfe_cache
                        .site_tracker
                        .record_visit(host, pkg_opt, src, wall_ms);
                }
            }
            let extracted_domain = tls_sni
                .or(http_host)
                .or_else(|| cached_domain.clone())
                .or_else(|| domain_ip_cache.lookup(dst_sa.ip(), now_ms));

            if let PrecedenceWinner::DomainProfile(dm) = resolve_precedence_for_flow(
                &profile,
                &owner,
                extracted_domain.as_deref(),
                dst_sa.ip(),
            ) {
                if matches!(dm.rule.action, DomainRouteAction::Block) {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: default_node.id,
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
                            failure: Some(FailureClass::PolicyDenied),
                        })
                        .await;
                    return;
                }
                execute_domain_profile_match(DomainExecArgs {
                    profile: Arc::clone(&profile),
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
                    to_upstream_rx,
                    from_upstream_tx,
                    wake,
                    tel_tx,
                    sid,
                    ngen,
                    pver,
                    now_ms,
                })
                .await;
                return;
            }

            // Default fallback to standard candidate chain with already-read `initial`.
            if let NodeKind::LocalCompat(compat) = default_node.kind.clone() {
                let owner_pkg = match &owner {
                    AppOwner::Known { package_name, .. } => Some(package_name.clone()),
                    _ => None,
                };
                let base_direct_ok = compute_base_direct_ok(
                    &profile,
                    owner_pkg.as_deref(),
                    extracted_domain.as_deref(),
                    &compat.sni_strategy_map,
                );
                continue_local_compat_tcp_with_initial(InitialCompatArgs {
                    node: default_node,
                    compat,
                    eff_family: default_family,
                    dst_sa,
                    app_pkg: owner_pkg,
                    domain_rule_id: None,
                    resolved_domain: extracted_domain.clone(),
                    prefer_direct: base_direct_ok,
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

            let mut last_failure = Some(FailureClass::NodeUnavailable);
            let mut last_node_id = default_node.id.clone();
            let mut last_family = default_family;
            for (cand, eff_fam) in &candidates {
                last_node_id = cand.id.clone();
                last_family = *eff_fam;
                let tgt = match extracted_domain.as_deref() {
                    Some(dom)
                        if !matches!(
                            cand.kind,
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
                match send_initial_and_pump_node(InitialPumpNodeArgs {
                    dial: ExternalDialArgs {
                        node: cand,
                        target: &tgt,
                        eff_family: *eff_fam,
                        has_ipv6,
                        secrets: &secrets,
                        extra_roots: &extra_roots,
                        attempt_timeout,
                        protector: &protector,
                        gfe_domain_hint: extracted_domain.as_deref(),
                        gfe_cache: &gfe_cache,
                        stacked: &StackedBindingOverrides::default(),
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
                    Ok(()) => return,
                    Err(fc) => {
                        last_failure = Some(fc);
                        if fc.is_neutral_to_node() {
                            break;
                        }
                    }
                }
            }

            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: last_node_id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: last_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: pre_up_bytes,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: last_failure,
                })
                .await;
        });
    }
}
