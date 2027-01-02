use bootfi_model::{LocalCompatProfile, NodeConfig, NodeId, NodeKind, SecretBundle};
use bootfi_transport::{
    connect_tcp_protected, connect_wss_tcp_relay, http_connect, https_connect, socks5_connect,
    ProxyAuth, ProxyTarget, SharedProtector, TlsClientProfile, TransportError,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

use super::caches::*;
use super::dns_proxy::*;
use super::health_and_policy::*;

pub(super) enum UpstreamConn {
    Tcp(TcpStream, Option<Box<bootfi_model::LocalCompatProfile>>),
    Dyn(Box<dyn AsyncReadWriteUnpin>),
}

pub(super) struct UpstreamDialCtx<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) dst_sa: SocketAddr,
    pub(super) target: ProxyTarget,
    pub(super) attempt_timeout: Duration,
    pub(super) extra_roots: &'a [Vec<u8>],
    pub(super) secrets: &'a SecretBundle,
    pub(super) has_ipv6: bool,
    pub(super) allow_os_dns: bool,
    pub(super) pool_caches:
        &'a Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    pub(super) plugin_registry: &'a Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) protector: &'a SharedProtector,
}

pub(super) async fn dial_upstream_conn(
    ctx: UpstreamDialCtx<'_>,
) -> Result<UpstreamConn, TransportError> {
    let UpstreamDialCtx {
        node,
        dst_sa,
        target,
        attempt_timeout,
        extra_roots,
        secrets,
        allow_os_dns,
        has_ipv6,
        pool_caches,
        plugin_registry,
        protector,
    } = ctx;
    let _ = (allow_os_dns, pool_caches);
    match &node.kind {
        NodeKind::Direct => {
            connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true)
                .await
                .map(|s| UpstreamConn::Tcp(s, None))
        }
        NodeKind::LocalCompat(c) => {
            connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true)
                .await
                .map(|s| UpstreamConn::Tcp(s, Some(Box::new(c.clone()))))
        }
        NodeKind::Socks5(s5) => {
            match resolve_host_port(
                &s5.host,
                s5.port,
                ResolveHostOpts {
                    allow_ipv6: s5.allow_ipv6 && has_ipv6,
                    prefer_ipv4: false,
                    allow_os_fallback: allow_os_dns,
                    allow_private_literal: true,
                },
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            {
                Some(proxy_sa) => {
                    let auth = s5.username.as_deref().map(|u| ProxyAuth {
                        username: u,
                        password: s5
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose())
                            .unwrap_or(""),
                        allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
                    });
                    socks5_connect(proxy_sa, &target, auth, attempt_timeout, protector.as_ref())
                        .await
                        .map(|s| UpstreamConn::Tcp(s, None))
                }
                None => Err(TransportError::node_unavailable_stub()),
            }
        }
        NodeKind::HttpProxy(hp) => {
            match resolve_host_port(
                &hp.host,
                hp.port,
                ResolveHostOpts {
                    allow_ipv6: hp.allow_ipv6 && has_ipv6,
                    prefer_ipv4: false,
                    allow_os_fallback: allow_os_dns,
                    allow_private_literal: true,
                },
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            {
                Some(proxy_sa) => {
                    let auth = hp.username.as_deref().map(|u| ProxyAuth {
                        username: u,
                        password: hp
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose())
                            .unwrap_or(""),
                        allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
                    });
                    http_connect(proxy_sa, &target, auth, attempt_timeout, protector.as_ref())
                        .await
                        .map(|s| UpstreamConn::Tcp(s, None))
                }
                None => Err(TransportError::node_unavailable_stub()),
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            match resolve_host_port(
                &hsp.host,
                hsp.port,
                ResolveHostOpts {
                    allow_ipv6: hsp.allow_ipv6 && has_ipv6,
                    prefer_ipv4: false,
                    allow_os_fallback: allow_os_dns,
                    allow_private_literal: true,
                },
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            {
                Some(proxy_sa) => {
                    let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
                    let auth_pair = hsp.username.as_deref().map(|u| {
                        let pw = hsp
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|v| v.expose())
                            .unwrap_or("");
                        (u, pw)
                    });
                    let tls = TlsClientProfile {
                        classical_curves_only: false,
                        extra_roots_pem: extra_roots.to_vec(),
                        ..TlsClientProfile::default()
                    };
                    let first = https_connect(
                        proxy_sa,
                        sni,
                        &target,
                        auth_pair,
                        &tls,
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await;
                    match first {
                        Ok(s) => Ok(UpstreamConn::Dyn(Box::new(s))),
                        Err(err)
                            if hsp.allow_classical_curves_fallback
                                && !matches!(
                                    err,
                                    TransportError::TlsCert(_) | TransportError::Auth(_)
                                ) =>
                        {
                            let fallback_tls = TlsClientProfile {
                                classical_curves_only: true,
                                extra_roots_pem: extra_roots.to_vec(),
                                ..TlsClientProfile::default()
                            };
                            https_connect(
                                proxy_sa,
                                sni,
                                &target,
                                auth_pair,
                                &fallback_tls,
                                attempt_timeout,
                                protector.as_ref(),
                            )
                            .await
                            .map(|s| UpstreamConn::Dyn(Box::new(s)))
                        }
                        Err(err) => Err(err),
                    }
                }
                None => Err(TransportError::node_unavailable_stub()),
            }
        }
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: wr.desync_mode,
                ..LocalCompatProfile::default()
            };
            connect_wss_tcp_relay(
                bootfi_transport::WssRelayConnectReq {
                    cfg: wr,
                    target_host: &dst_sa.ip().to_string(),
                    target_port: dst_sa.port(),
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: false,
                    timeout: attempt_timeout,
                },
                protector.as_ref(),
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: xr.desync_mode,
                ..LocalCompatProfile::default()
            };
            bootfi_transport::connect_xhttp_relay(
                bootfi_transport::XhttpRelayConnectReq {
                    cfg: xr,
                    target_host: &dst_sa.ip().to_string(),
                    target_port: dst_sa.port(),
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: false,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: xd.desync_mode,
                ..LocalCompatProfile::default()
            };
            bootfi_transport::connect_xdrive_relay_with_secrets(
                bootfi_transport::XdriveRelayConnectReq {
                    cfg: xd,
                    target_host: &dst_sa.ip().to_string(),
                    target_port: dst_sa.port(),
                    auth_token: token,
                    s3_secret_key: s3_secret,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await
            .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: wt.desync_mode,
                ..LocalCompatProfile::default()
            };
            bootfi_transport::connect_wasm_transport_with_arc(
                bootfi_transport::WasmTransportConnectReq {
                    cfg: wt,
                    target_host: &dst_sa.ip().to_string(),
                    target_port: dst_sa.port(),
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await
            .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::ProxyPool(pp) => {
            let token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: pp.desync_mode,
                ..LocalCompatProfile::default()
            };
            let pool_cache = {
                let mut map = pool_caches.lock();
                Arc::clone(
                    map.entry(node.id.clone())
                        .or_insert_with(|| Arc::new(bootfi_transport::ProxyIpPoolCache::default())),
                )
            };
            bootfi_transport::connect_proxy_pool_cached_with_secrets(
                pool_cache.as_ref(),
                bootfi_transport::ProxyPoolConnectReq {
                    cfg: pp,
                    target_host: &dst_sa.ip().to_string(),
                    target_port: dst_sa.port(),
                    source_auth_token: token,
                    vless_uuid,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: None,
                    outer_desync_override: None,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await
            .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::DnsTunnel(dt) => {
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile {
                desync_mode: dt.desync_mode,
                ..LocalCompatProfile::default()
            };
            bootfi_transport::connect_dns_tunnel(
                dt,
                &dst_sa.ip().to_string(),
                dst_sa.port(),
                &tls,
                &compat,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::Vless(v) => {
            if let Some(uuid_str) = secrets.get(&v.uuid_ref).map(|s| s.expose()) {
                let tls = TlsClientProfile {
                    classical_curves_only: false,
                    extra_roots_pem: extra_roots.to_vec(),
                    ..TlsClientProfile::default()
                };
                let compat = LocalCompatProfile {
                    desync_mode: v.desync_mode,
                    ..LocalCompatProfile::default()
                };
                let target = ProxyTarget::SocketAddr(dst_sa);
                bootfi_transport::connect_vless_stream(
                    bootfi_transport::VlessStreamConnectReq {
                        cfg: v,
                        uuid_str,
                        cmd: bootfi_transport::VlessCmd::Tcp,
                        target: &target,
                        edge_override: None,
                        compat: &compat,
                        tls_profile: &tls,
                        timeout: attempt_timeout,
                    },
                    Arc::clone(protector),
                )
                .await
                .map(|(s, _)| UpstreamConn::Dyn(Box::new(s)))
            } else {
                Err(TransportError::Auth("Missing VLESS UUID secret".into()))
            }
        }
        NodeKind::Hysteria2(h2) => {
            if let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) {
                let sal = h2
                    .salamander_password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|s| s.expose());
                let tls = TlsClientProfile {
                    classical_curves_only: false,
                    extra_roots_pem: extra_roots.to_vec(),
                    ..TlsClientProfile::default()
                };
                let target = ProxyTarget::SocketAddr(dst_sa);
                bootfi_transport::connect_hysteria2_tcp(
                    h2,
                    pw,
                    sal,
                    &target,
                    &tls,
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .map(|s| UpstreamConn::Dyn(Box::new(s)))
            } else {
                Err(TransportError::Auth(
                    "Missing Hysteria2 password secret".into(),
                ))
            }
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let target = ProxyTarget::SocketAddr(dst_sa);
            bootfi_transport::connect_trusttunnel(
                tt,
                pw,
                &target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::AnyTls(at) => {
            if let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) {
                let tls = TlsClientProfile {
                    classical_curves_only: false,
                    extra_roots_pem: extra_roots.to_vec(),
                    ..TlsClientProfile::default()
                };
                let target = ProxyTarget::SocketAddr(dst_sa);
                bootfi_transport::connect_anytls_tcp(
                    at,
                    pw,
                    &target,
                    &tls,
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .map(|s| UpstreamConn::Dyn(Box::new(s)))
            } else {
                Err(TransportError::Auth(
                    "Missing AnyTLS password secret".into(),
                ))
            }
        }
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let compat = LocalCompatProfile::default();
            let h = dst_sa.ip().to_string();
            bootfi_transport::connect_webrtc_sfu(
                bootfi_transport::WebRtcSfuConnectReq {
                    cfg: sfu,
                    token: tok,
                    target_host: &h,
                    target_port: dst_sa.port(),
                    tls_profile: &tls,
                    compat: &compat,
                    timeout: attempt_timeout,
                },
                protector.as_ref(),
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::Plugin(pl) => {
            let target = ProxyTarget::SocketAddr(dst_sa);
            bootfi_transport::connect_plugin_transport_tcp(
                Arc::clone(plugin_registry),
                pl,
                &target,
                secrets,
                attempt_timeout,
            )
            .await
            .map(|s| UpstreamConn::Dyn(Box::new(s)))
        }
        NodeKind::TurnRelay(_) | NodeKind::Warp(_) | NodeKind::WireGuard(_) => {
            Err(TransportError::node_unavailable_stub())
        }
    }
}
