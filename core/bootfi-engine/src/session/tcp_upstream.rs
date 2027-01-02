use bootfi_model::{
    FailureClass, FlowKey, IpFamily, NodeConfig, NodeKind, QualityProfile, TransportProto,
};
use bootfi_transport::ProxyTarget;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::health_and_policy::*;
use super::pumps::*;
use super::state::*;
use super::tcp_compat_flow::*;
use super::tcp_upstream_dial::*;
use super::types::*;

pub(super) struct TcpBridgeArgs {
    pub(super) flow_key: FlowKey,
    pub(super) app_pkg: Option<String>,
    pub(super) cached_domain: Option<String>,
    pub(super) candidates: Vec<(NodeConfig, IpFamily)>,
    pub(super) quality: QualityProfile,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
}

impl SessionState {
    pub(super) fn spawn_tcp_upstream_bridge(&self, args: TcpBridgeArgs) {
        let TcpBridgeArgs {
            flow_key,
            app_pkg,
            cached_domain,
            candidates,
            quality,
            mut to_upstream_rx,
            from_upstream_tx,
        } = args;
        let protector = Arc::clone(&self.protector);
        let profile = Arc::clone(&self.profile);
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let has_ipv6 = self.network.has_ipv6;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let tel_tx = self.telemetry_tx.clone();
        let netstack_wake = Arc::clone(&self.netstack_wake);
        let desync_cache = Arc::clone(&self.desync_cache);
        let tg_ws_cache = Arc::clone(&self.tg_ws_cache);
        let gfe_cache = Arc::clone(&self.gfe_cache);
        let proxy_pool_caches = Arc::clone(&self.proxy_pool_caches);
        let next_stream_flow_id = Arc::clone(&self.next_stream_flow_id);
        let allow_os_dns = allow_os_dns_fallback(&self.profile);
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
            if let Some((first_node, eff_family)) = candidates.first().cloned() {
                if let NodeKind::LocalCompat(compat) = first_node.kind.clone() {
                    run_local_compat_tcp_flow(LocalCompatFlowArgs {
                        node: first_node,
                        compat,
                        eff_family,
                        dst_sa,
                        app_pkg,
                        resolved_domain: cached_domain,
                        profile: Some(profile),
                        quality,
                        timeout,
                        extra_roots,
                        protector,
                        desync_cache,
                        tg_ws_cache,
                        gfe_cache,
                        to_upstream_rx,
                        from_upstream_tx,
                        wake: netstack_wake,
                        tel_tx,
                        sid,
                        ngen,
                        pver,
                    })
                    .await;
                    return;
                }
            }

            let mut last_failure = Some(FailureClass::NodeUnavailable);
            let mut last_node_id = candidates
                .first()
                .map(|(n, _)| n.id.clone())
                .unwrap_or_default();
            let mut last_family = candidates
                .first()
                .map(|(_, f)| *f)
                .unwrap_or_else(|| flow_key.ip_family());

            let total_attempts = candidates.len();
            let attempt_timeout = if total_attempts > 1 {
                timeout.min(Duration::from_secs(4))
            } else {
                timeout
            };

            for (idx, (node, eff_family)) in candidates.into_iter().enumerate() {
                let started = Instant::now();
                last_node_id = node.id.clone();
                last_family = eff_family;
                let target = ProxyTarget::SocketAddr(dst_sa);
                let conn_res = dial_upstream_conn(UpstreamDialCtx {
                    node: &node,
                    dst_sa,
                    target,
                    attempt_timeout,
                    extra_roots: &extra_roots,
                    secrets: &secrets,
                    allow_os_dns,
                    has_ipv6,
                    pool_caches: &proxy_pool_caches,
                    plugin_registry: &gfe_cache.plugin_registry,
                    protector: &protector,
                })
                .await;

                match conn_res {
                    Ok(conn) => {
                        let rtt = started.elapsed().as_millis() as u32;
                        let plugin_atts = gfe_cache.plugin_attachments.read().clone();
                        let (up_bytes, down_bytes, failure) = match conn {
                            UpstreamConn::Tcp(mut s, compat) => {
                                let stream_flow_id =
                                    next_stream_flow_id.fetch_add(1, Ordering::Relaxed);
                                let stream_meta = bootfi_plugin_api::StreamMeta {
                                    flow_id: stream_flow_id,
                                    host: cached_domain.clone(),
                                    dst_ip: dst_sa.ip().to_string(),
                                    dst_port: dst_sa.port(),
                                    node_id: Some(node.id.clone()),
                                    app_package: app_pkg.clone(),
                                };
                                let matched_plugin = gfe_cache
                                    .plugin_registry
                                    .plugins_for_hook(
                                        bootfi_plugin_api::PluginHookKind::StreamTransform,
                                        &plugin_atts,
                                        stream_meta.host.as_deref(),
                                        stream_meta.node_id.as_deref(),
                                    )
                                    .into_iter()
                                    .next();
                                if let Some(binding) = matched_plugin {
                                    let open_res = tokio::task::spawn_blocking(move || {
                                        binding.plugin.open_stream(&stream_meta)
                                    })
                                    .await;
                                    match open_res {
                                        Ok(Ok(inst)) => {
                                            let mut wrapped =
                                                bootfi_transport::PluginObfsStream::new(s, inst);
                                            pump_generic_stream(
                                                &mut wrapped,
                                                &mut to_upstream_rx,
                                                &from_upstream_tx,
                                                &netstack_wake,
                                            )
                                            .await
                                        }
                                        Ok(Err(e)) => {
                                            tracing::warn!(error = %e, "StreamTransform open_stream failed; failing closed");
                                            (0, 0, Some(FailureClass::NodeUnavailable))
                                        }
                                        Err(e) => {
                                            tracing::warn!(error = %e, "StreamTransform join failed; failing closed");
                                            (0, 0, Some(FailureClass::NodeUnavailable))
                                        }
                                    }
                                } else {
                                    pump_tcp_stream(
                                        &mut s,
                                        &mut to_upstream_rx,
                                        &from_upstream_tx,
                                        &netstack_wake,
                                        compat.as_deref(),
                                    )
                                    .await
                                }
                            }
                            UpstreamConn::Dyn(mut s) => {
                                let stream_flow_id =
                                    next_stream_flow_id.fetch_add(1, Ordering::Relaxed);
                                let stream_meta = bootfi_plugin_api::StreamMeta {
                                    flow_id: stream_flow_id,
                                    host: cached_domain.clone(),
                                    dst_ip: dst_sa.ip().to_string(),
                                    dst_port: dst_sa.port(),
                                    node_id: Some(node.id.clone()),
                                    app_package: app_pkg.clone(),
                                };
                                let matched_plugin = gfe_cache
                                    .plugin_registry
                                    .plugins_for_hook(
                                        bootfi_plugin_api::PluginHookKind::StreamTransform,
                                        &plugin_atts,
                                        stream_meta.host.as_deref(),
                                        stream_meta.node_id.as_deref(),
                                    )
                                    .into_iter()
                                    .next();
                                if let Some(binding) = matched_plugin {
                                    let open_res = tokio::task::spawn_blocking(move || {
                                        binding.plugin.open_stream(&stream_meta)
                                    })
                                    .await;
                                    match open_res {
                                        Ok(Ok(inst)) => {
                                            let mut wrapped =
                                                bootfi_transport::PluginObfsStream::new(s, inst);
                                            pump_generic_stream(
                                                &mut wrapped,
                                                &mut to_upstream_rx,
                                                &from_upstream_tx,
                                                &netstack_wake,
                                            )
                                            .await
                                        }
                                        Ok(Err(e)) => {
                                            tracing::warn!(error = %e, "StreamTransform open_stream failed; failing closed");
                                            (0, 0, Some(FailureClass::NodeUnavailable))
                                        }
                                        Err(e) => {
                                            tracing::warn!(error = %e, "StreamTransform join failed; failing closed");
                                            (0, 0, Some(FailureClass::NodeUnavailable))
                                        }
                                    }
                                } else {
                                    pump_generic_stream(
                                        s.as_mut(),
                                        &mut to_upstream_rx,
                                        &from_upstream_tx,
                                        &netstack_wake,
                                    )
                                    .await
                                }
                            }
                        };
                        let _ = tel_tx
                            .send(TelemetryMsg::FlowOutcome {
                                node_id: node.id,
                                session_id: sid,
                                net_gen: ngen,
                                policy_ver: pver,
                                proto: TransportProto::Tcp,
                                family: eff_family,
                                quality,
                                rtt_ms: Some(rtt),
                                jitter_ms: None,
                                up_bytes,
                                down_bytes,
                                is_one_way: false,
                                failure,
                            })
                            .await;
                        return;
                    }
                    Err(e) => {
                        let fc = e.failure_class();
                        last_failure = Some(fc);
                        if idx + 1 < total_attempts && !fc.is_neutral_to_node() {
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: 0,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(fc),
                                })
                                .await;
                            continue;
                        }
                        break;
                    }
                }
            }

            let _ = from_upstream_tx.send(Vec::new()).await;
            netstack_wake.notify_one();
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
                    up_bytes: 0,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: last_failure,
                })
                .await;
        });
    }
}
