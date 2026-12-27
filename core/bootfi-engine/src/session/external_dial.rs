use bootfi_model::{
    is_private_or_lan_ip, IpFamily, LocalCompatProfile, NetworkGeneration, NodeConfig, NodeKind,
    SecretBundle, TcpDesyncMode,
};
use bootfi_transport::{
    connect_wss_tcp_relay_with_options, http_connect, http_connect_with_compat, https_connect,
    https_connect_with_desync, is_telegram_dc_ip, resolve_strategy, socks5_connect, ProxyAuth,
    ProxyTarget, SharedProtector, TlsClientProfile, TransportError,
};
use std::sync::Arc;
use std::time::Duration;

use super::caches::*;
use super::dns_proxy::*;
use super::health_and_policy::*;
use super::tcp_compat_flow::*;
use super::types::*;

pub(super) struct ExternalDialArgs<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) target: &'a ProxyTarget,
    pub(super) eff_family: IpFamily,
    pub(super) has_ipv6: bool,
    pub(super) secrets: &'a SecretBundle,
    pub(super) extra_roots: &'a [Vec<u8>],
    pub(super) attempt_timeout: Duration,
    pub(super) protector: &'a SharedProtector,
    pub(super) gfe_domain_hint: Option<&'a str>,
    pub(super) gfe_cache: &'a RuntimeVipFailover,
    pub(super) stacked: &'a StackedBindingOverrides,
    pub(super) ngen: NetworkGeneration,
}

pub(super) async fn connect_external_or_direct(
    args: ExternalDialArgs<'_>,
) -> Result<Box<dyn AsyncReadWriteUnpin>, TransportError> {
    let ExternalDialArgs {
        node,
        target,
        eff_family,
        has_ipv6,
        secrets,
        extra_roots,
        attempt_timeout,
        protector,
        gfe_domain_hint,
        gfe_cache,
        stacked,
        ngen,
    } = args;
    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => match target {
            ProxyTarget::SocketAddr(sa) => {
                let s = connect_tcp_with_fallbacks(TcpFallbackDialOpts {
                    dst_sa: *sa,
                    attempt_timeout,
                    protector,
                    tcp_mss: None,
                    tcp_window_clamp: None,
                    is_tg_dc: is_telegram_dc_ip(sa.ip()),
                    sni_host: gfe_domain_hint,
                    gfe_cache,
                    ngen,
                })
                .await?;
                Ok(Box::new(s))
            }
            ProxyTarget::Domain { host, port } => {
                let sa = resolve_host_port(
                    host,
                    *port,
                    ResolveHostOpts {
                        allow_ipv6: eff_family == IpFamily::V6,
                        prefer_ipv4: false,
                        allow_os_fallback: false,
                        allow_private_literal: false,
                    },
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?;
                let s = connect_tcp_with_fallbacks(TcpFallbackDialOpts {
                    dst_sa: sa,
                    attempt_timeout,
                    protector,
                    tcp_mss: None,
                    tcp_window_clamp: None,
                    is_tg_dc: is_telegram_dc_ip(sa.ip()),
                    sni_host: Some(host.as_str()),
                    gfe_cache,
                    ngen,
                })
                .await?;
                Ok(Box::new(s))
            }
        },
        NodeKind::Socks5(s5) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &s5.host,
                    s5.port,
                    ResolveHostOpts {
                        allow_ipv6: s5.allow_ipv6 && has_ipv6,
                        prefer_ipv4: false,
                        allow_os_fallback: false,
                        allow_private_literal: true,
                    },
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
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
            let s =
                socks5_connect(proxy_sa, target, auth, attempt_timeout, protector.as_ref()).await?;
            Ok(Box::new(s))
        }
        NodeKind::HttpProxy(hp) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &hp.host,
                    hp.port,
                    ResolveHostOpts {
                        allow_ipv6: hp.allow_ipv6 && has_ipv6,
                        prefer_ipv4: false,
                        allow_os_fallback: false,
                        allow_private_literal: true,
                    },
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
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
            let s = match stacked.outer_desync {
                Some(mode) if mode != TcpDesyncMode::Auto => {
                    let strat = resolve_strategy(mode, None);
                    http_connect_with_compat(
                        proxy_sa,
                        target,
                        auth,
                        &LocalCompatProfile::default(),
                        Some(strat),
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await?
                }
                _ => {
                    http_connect(proxy_sa, target, auth, attempt_timeout, protector.as_ref())
                        .await?
                }
            };
            Ok(Box::new(s))
        }
        NodeKind::HttpsProxy(hsp) => {
            let proxy_sa = match stacked.edge_override {
                Some(ov) if !is_private_or_lan_ip(ov.ip()) => ov,
                _ => resolve_host_port(
                    &hsp.host,
                    hsp.port,
                    ResolveHostOpts {
                        allow_ipv6: hsp.allow_ipv6 && has_ipv6,
                        prefer_ipv4: false,
                        allow_os_fallback: false,
                        allow_private_literal: true,
                    },
                    attempt_timeout,
                    protector.as_ref(),
                )
                .await
                .ok_or_else(TransportError::node_unavailable_stub)?,
            };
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
            if let Some(mode) = stacked.outer_desync.filter(|&m| m != TcpDesyncMode::Auto) {
                let strat = resolve_strategy(mode, None);
                let compat = LocalCompatProfile {
                    desync_mode: mode,
                    ..LocalCompatProfile::default()
                };
                match https_connect_with_desync(
                    bootfi_transport::HttpsDesyncConnectReq {
                        proxy_addr: proxy_sa,
                        sni_host: sni,
                        target,
                        auth: auth_pair,
                        tls_profile: &tls,
                        compat: &compat,
                        strategy: strat,
                        timeout: attempt_timeout,
                    },
                    protector.as_ref(),
                )
                .await
                {
                    Ok(s) => return Ok(Box::new(s)),
                    Err(err @ (TransportError::TlsCert(_) | TransportError::Auth(_))) => {
                        return Err(err);
                    }
                    Err(_err) if hsp.allow_classical_curves_fallback => {
                        let fallback_tls = TlsClientProfile {
                            classical_curves_only: true,
                            extra_roots_pem: extra_roots.to_vec(),
                            ..TlsClientProfile::default()
                        };
                        let s = https_connect_with_desync(
                            bootfi_transport::HttpsDesyncConnectReq {
                                proxy_addr: proxy_sa,
                                sni_host: sni,
                                target,
                                auth: auth_pair,
                                tls_profile: &fallback_tls,
                                compat: &compat,
                                strategy: strat,
                                timeout: attempt_timeout,
                            },
                            protector.as_ref(),
                        )
                        .await?;
                        return Ok(Box::new(s));
                    }
                    Err(err) => return Err(err),
                }
            }
            match https_connect(
                proxy_sa,
                sni,
                target,
                auth_pair,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await
            {
                Ok(s) => Ok(Box::new(s)),
                Err(err)
                    if hsp.allow_classical_curves_fallback
                        && !matches!(err, TransportError::TlsCert(_) | TransportError::Auth(_)) =>
                {
                    let fallback_tls = TlsClientProfile {
                        classical_curves_only: true,
                        extra_roots_pem: extra_roots.to_vec(),
                        ..TlsClientProfile::default()
                    };
                    let s = https_connect(
                        proxy_sa,
                        sni,
                        target,
                        auth_pair,
                        &fallback_tls,
                        attempt_timeout,
                        protector.as_ref(),
                    )
                    .await?;
                    Ok(Box::new(s))
                }
                Err(err) => Err(err),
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
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(wr.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = connect_wss_tcp_relay_with_options(
                bootfi_transport::WssRelayConnectReq {
                    cfg: wr,
                    target_host: &t_host,
                    target_port: t_port,
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: stacked.edge_override,
                    outer_desync_override: outer_strat,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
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
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(xr.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_xhttp_relay_with_options(
                bootfi_transport::XhttpRelayConnectReq {
                    cfg: xr,
                    target_host: &t_host,
                    target_port: t_port,
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: stacked.edge_override,
                    outer_desync_override: outer_strat,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(xd.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_xdrive_relay_with_secrets(
                bootfi_transport::XdriveRelayConnectReq {
                    cfg: xd,
                    target_host: &t_host,
                    target_port: t_port,
                    auth_token: token,
                    s3_secret_key: xd
                        .s3_secret_key_ref
                        .as_deref()
                        .and_then(|r| secrets.get(r))
                        .map(|v| v.expose()),
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: stacked.edge_override,
                    outer_desync_override: outer_strat,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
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
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(wt.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let (s, _meta) = bootfi_transport::connect_wasm_transport_with_arc(
                bootfi_transport::WasmTransportConnectReq {
                    cfg: wt,
                    target_host: &t_host,
                    target_port: t_port,
                    auth_token: token,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: stacked.edge_override,
                    outer_desync_override: outer_strat,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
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
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(pp.desync_mode);
            let outer_strat = (effective_outer_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(effective_outer_mode, None));
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let pool_cache = {
                let mut map = gfe_cache.pool_caches.lock();
                Arc::clone(
                    map.entry(node.id.clone())
                        .or_insert_with(|| Arc::new(bootfi_transport::ProxyIpPoolCache::default())),
                )
            };
            let (s, _meta) = bootfi_transport::connect_proxy_pool_cached_with_secrets(
                pool_cache.as_ref(),
                bootfi_transport::ProxyPoolConnectReq {
                    cfg: pp,
                    target_host: &t_host,
                    target_port: t_port,
                    source_auth_token: token,
                    vless_uuid,
                    tls_profile: &tls,
                    compat: &compat,
                    edge_override: stacked.edge_override,
                    outer_desync_override: outer_strat,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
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
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.clone(), *port),
                ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
            };
            let s = bootfi_transport::connect_dns_tunnel(
                dt,
                &t_host,
                t_port,
                &tls,
                &compat,
                attempt_timeout,
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::Vless(v) => {
            let uuid = secrets
                .get(&v.uuid_ref)
                .ok_or_else(|| TransportError::Auth("Missing VLESS UUID secret".into()))?
                .expose();
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let effective_outer_mode = stacked
                .outer_desync
                .filter(|&m| m != TcpDesyncMode::Auto)
                .unwrap_or(v.desync_mode);
            let compat = LocalCompatProfile {
                desync_mode: effective_outer_mode,
                ..LocalCompatProfile::default()
            };
            let (s, _meta) = bootfi_transport::connect_vless_stream(
                bootfi_transport::VlessStreamConnectReq {
                    cfg: v,
                    uuid_str: uuid,
                    cmd: bootfi_transport::VlessCmd::Tcp,
                    target,
                    edge_override: stacked.edge_override,
                    compat: &compat,
                    tls_profile: &tls,
                    timeout: attempt_timeout,
                },
                Arc::clone(protector),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::Hysteria2(h2) => {
            let pw = secrets
                .get(&h2.password_ref)
                .ok_or_else(|| TransportError::Auth("Missing Hysteria2 password".into()))?
                .expose();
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
            let s = bootfi_transport::connect_hysteria2_tcp(
                h2,
                pw,
                sal,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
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
            let s = bootfi_transport::connect_trusttunnel(
                tt,
                pw,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::AnyTls(at) => {
            let pw = secrets
                .get(&at.password_ref)
                .ok_or_else(|| TransportError::Auth("Missing AnyTLS password".into()))?
                .expose();
            let tls = TlsClientProfile {
                classical_curves_only: false,
                extra_roots_pem: extra_roots.to_vec(),
                ..TlsClientProfile::default()
            };
            let s = bootfi_transport::connect_anytls_tcp(
                at,
                pw,
                target,
                &tls,
                attempt_timeout,
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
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
            let (t_host, t_port) = match target {
                ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                ProxyTarget::SocketAddr(sa) => {
                    let h = sa.ip().to_string();
                    let s = bootfi_transport::connect_webrtc_sfu(
                        bootfi_transport::WebRtcSfuConnectReq {
                            cfg: sfu,
                            token: tok,
                            target_host: &h,
                            target_port: sa.port(),
                            tls_profile: &tls,
                            compat: &compat,
                            timeout: attempt_timeout,
                        },
                        protector.as_ref(),
                    )
                    .await?;
                    return Ok(Box::new(s));
                }
            };
            let s = bootfi_transport::connect_webrtc_sfu(
                bootfi_transport::WebRtcSfuConnectReq {
                    cfg: sfu,
                    token: tok,
                    target_host: t_host,
                    target_port: t_port,
                    tls_profile: &tls,
                    compat: &compat,
                    timeout: attempt_timeout,
                },
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::Plugin(pl) => {
            let s = bootfi_transport::connect_plugin_transport_tcp(
                Arc::clone(&gfe_cache.plugin_registry),
                pl,
                target,
                secrets,
                attempt_timeout,
            )
            .await?;
            Ok(Box::new(s))
        }
        NodeKind::TurnRelay(_) | NodeKind::Warp(_) | NodeKind::WireGuard(_) => {
            Err(TransportError::node_unavailable_stub())
        }
    }
}
