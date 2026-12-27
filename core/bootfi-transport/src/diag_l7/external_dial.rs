use crate::dns_tunnel::connect_dns_tunnel;
use crate::local_compat::DesyncStrategy;
use crate::proxy::ProxyTarget;
use crate::proxy_pool::{connect_proxy_pool_cached_with_secrets, ProxyIpPoolCache};
use crate::socket::SharedProtector;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wasm_transport::connect_wasm_transport_with_arc;
use crate::wss_relay::connect_wss_tcp_relay_with_options;
use crate::xdrive::connect_xdrive_relay_with_secrets;
use crate::xhttp::connect_xhttp_relay_with_options;
use bootfi_model::{LocalCompatProfile, NodeConfig, NodeKind, SecretBundle};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::external_node::{
    classify_inner_l7_err, classify_outer_transport_err, ExternalProbeError, ExternalProbeSuccess,
};
use super::http_l7::{probe_tls_http_l7, L7ProbeSpec};

/// Input bundle for layered external-node probes (`probe_target_via_external_node_layered` / `probe_relay_node_layered`).
pub struct ExternalNodeProbeReq<'a> {
    pub node: &'a NodeConfig,
    pub secrets: &'a SecretBundle,
    pub bootstrap_doh: &'a [(SocketAddr, &'a str, &'a str)],
    pub compat: &'a LocalCompatProfile,
    pub target_host: &'a str,
    pub target_port: u16,
    pub l7_spec: &'a L7ProbeSpec,
    pub outer_desync_hint: Option<DesyncStrategy>,
    pub edge_override: Option<SocketAddr>,
    pub allow_outer_desync_cascade: bool,
    pub allow_cf_edge_discovery: bool,
    pub timeout: Duration,
}

/// Layered probe through a user-configured external proxy or WSS relay node:
/// - Applies optional Layer 1 clean-edge IP/port override (and CF clean-edge discovery)
/// - Applies optional Layer 2 outer DPI desync (or bounded cascade on `HttpsProxy` / `WssRelay` / `HttpProxy`)
/// - Verifies inner TLS + L7 target response (including geo/WAF markers and 20 KB body check)
pub(super) async fn probe_relay_node_layered(
    req: ExternalNodeProbeReq<'_>,
    protector: SharedProtector,
) -> Result<ExternalProbeSuccess, ExternalProbeError> {
    let ExternalNodeProbeReq {
        node,
        secrets,
        bootstrap_doh: _bootstrap_doh,
        compat,
        target_host,
        target_port,
        l7_spec,
        outer_desync_hint,
        edge_override,
        allow_outer_desync_cascade,
        allow_cf_edge_discovery,
        timeout,
    } = req;
    if !node.enabled {
        return Err(ExternalProbeError::OuterUnreachable(
            "node_disabled".to_string(),
        ));
    }
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let _proxy_target = ProxyTarget::Domain {
        host: target_host.to_string(),
        port: target_port,
    };

    match &node.kind {
        NodeKind::WssRelay(wr) => {
            let tok = wr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_wss_tcp_relay_with_options(
                crate::wss_relay::WssRelayConnectReq {
                    cfg: wr,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override,
                    outer_desync_override: outer_desync_hint,
                    allow_cf_edge_discovery,
                    allow_outer_desync_cascade,
                    timeout,
                },
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::XhttpRelay(xr) => {
            let tok = xr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_xhttp_relay_with_options(
                crate::xhttp::XhttpRelayConnectReq {
                    cfg: xr,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override,
                    outer_desync_override: outer_desync_hint,
                    allow_cf_edge_discovery,
                    allow_outer_desync_cascade,
                    timeout,
                },
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::XdriveRelay(xd) => {
            let tok = xd
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_xdrive_relay_with_secrets(
                crate::xdrive::XdriveRelayConnectReq {
                    cfg: xd,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    s3_secret_key: s3_secret.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override,
                    outer_desync_override: outer_desync_hint,
                    allow_cf_edge_discovery,
                    allow_outer_desync_cascade,
                    timeout,
                },
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::WasmTransport(wt) => {
            let tok = wt
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_wasm_transport_with_arc(
                crate::wasm_transport::WasmTransportConnectReq {
                    cfg: wt,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override,
                    outer_desync_override: outer_desync_hint,
                    allow_cf_edge_discovery,
                    allow_outer_desync_cascade,
                    timeout,
                },
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::ProxyPool(pp) => {
            let tok = pp
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let pool_cache = ProxyIpPoolCache::default();
            let (stream, meta) = connect_proxy_pool_cached_with_secrets(
                &pool_cache,
                crate::proxy_pool::ProxyPoolConnectReq {
                    cfg: pp,
                    target_host,
                    target_port,
                    source_auth_token: tok.as_deref(),
                    vless_uuid: vless_uuid.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override,
                    outer_desync_override: outer_desync_hint,
                    timeout,
                },
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::DnsTunnel(dt) => {
            let stream = connect_dns_tunnel(
                dt,
                target_host,
                target_port,
                &tls,
                compat,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Hysteria2(h2) => {
            let pw = secrets
                .get(&h2.password_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::hysteria2::connect_hysteria2_tcp(
                h2,
                pw,
                sal,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Warp(_) => Err(ExternalProbeError::InnerOther(
            "WARP probe uses dedicated WireGuard/MASQUE health check".to_string(),
        )),
        NodeKind::TurnRelay(_) => Err(ExternalProbeError::InnerOther(
            "TURN probe uses STUN/TURN Allocate check".to_string(),
        )),
        NodeKind::Plugin(_) => Err(ExternalProbeError::InnerOther(
            "Plugin transport probe requires PluginRegistry".to_string(),
        )),
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let stream = crate::webrtc_sfu::connect_webrtc_sfu(
                crate::webrtc_sfu::WebRtcSfuConnectReq {
                    cfg: sfu,
                    token: tok,
                    target_host,
                    target_port,
                    tls_profile: &tls,
                    compat,
                    timeout,
                },
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::trusttunnel::connect_trusttunnel(
                tt,
                pw,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::AnyTls(at) => {
            let pw = secrets
                .get(&at.password_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::anytls::connect_anytls_tcp(
                at,
                pw,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Vless(v) => {
            let uuid_str = secrets
                .get(&v.uuid_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let (stream, meta) = crate::vless::connect_vless_stream(
                crate::vless::VlessStreamConnectReq {
                    cfg: v,
                    uuid_str,
                    cmd: crate::vless::VlessCmd::Tcp,
                    target: &target,
                    edge_override,
                    compat,
                    tls_profile: &tls,
                    timeout,
                },
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Direct | NodeKind::LocalCompat(_) | NodeKind::WireGuard(_) => Err(
            ExternalProbeError::OuterUnreachable("unsupported_external_probe_kind".to_string()),
        ),
        _ => Err(ExternalProbeError::InnerOther(
            "handled by external_node".to_string(),
        )),
    }
}
