use bootfi_model::{LocalCompatProfile, NodeId, SecretBundle};
use bootfi_transport::{
    connect_wss_tcp_relay, http_connect, https_connect, socks5_connect, ProxyAuth, ProxyTarget,
    SharedProtector, TlsClientProfile, TransportError,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::dns_proxy::*;

#[derive(Clone)]
pub(super) enum ProxyDnsTransport<'a> {
    Socks5 {
        proxy_sa: SocketAddr,
        auth: Option<ProxyAuth<'a>>,
        udp_associate: bool,
        remote_dns: bool,
    },
    HttpConnect {
        proxy_sa: SocketAddr,
        https_sni: Option<(&'a str, &'a TlsClientProfile)>,
        auth: Option<ProxyAuth<'a>>,
    },
    WssRelay {
        cfg: &'a bootfi_model::WssRelayConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
    },
    XhttpRelay {
        cfg: &'a bootfi_model::XhttpRelayConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    Vless {
        cfg: &'a bootfi_model::VlessConfig,
        uuid: &'a str,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    Hysteria2 {
        cfg: &'a bootfi_model::Hysteria2Config,
        password: &'a str,
        salamander_password: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
    },
    TrustTunnel {
        cfg: &'a bootfi_model::TrustTunnelConfig,
        password: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
    },
    AnyTls {
        cfg: &'a bootfi_model::AnyTlsConfig,
        password: &'a str,
        relay_tls: &'a TlsClientProfile,
    },
    XdriveRelay {
        cfg: &'a bootfi_model::XdriveRelayConfig,
        token: Option<&'a str>,
        s3_secret: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    WasmTransport {
        cfg: &'a bootfi_model::WasmTransportConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    ProxyPool {
        node_id: &'a str,
        pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
        cfg: &'a bootfi_model::ProxyPoolConfig,
        source_token: Option<&'a str>,
        vless_uuid: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    DnsTunnel {
        cfg: &'a bootfi_model::DnsTunnelConfig,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
        protector: SharedProtector,
    },
    WebRtcSfu {
        cfg: &'a bootfi_model::WebRtcSfuConfig,
        token: Option<&'a str>,
        relay_tls: &'a TlsClientProfile,
        compat: LocalCompatProfile,
    },
    Plugin {
        cfg: &'a bootfi_model::PluginNodeConfig,
        secrets: &'a SecretBundle,
        registry: Arc<bootfi_plugin_host::PluginRegistry>,
    },
}

impl ProxyDnsTransport<'_> {
    pub(super) fn remote_dns(&self) -> bool {
        match self {
            Self::Socks5 { remote_dns, .. } => *remote_dns,
            Self::Plugin { cfg, .. } => cfg.remote_dns,
            Self::HttpConnect { .. }
            | Self::WssRelay { .. }
            | Self::XhttpRelay { .. }
            | Self::Vless { .. }
            | Self::Hysteria2 { .. }
            | Self::TrustTunnel { .. }
            | Self::AnyTls { .. }
            | Self::XdriveRelay { .. }
            | Self::WasmTransport { .. }
            | Self::ProxyPool { .. }
            | Self::DnsTunnel { .. }
            | Self::WebRtcSfu { .. } => true,
        }
    }

    pub(super) async fn open_stream(
        &self,
        target: &ProxyTarget,
        timeout: Duration,
        protector: &dyn bootfi_transport::SocketProtector,
    ) -> Result<Box<dyn AsyncReadWriteUnpin>, TransportError> {
        match self {
            Self::Socks5 { proxy_sa, auth, .. } => {
                let s = socks5_connect(*proxy_sa, target, auth.clone(), timeout, protector).await?;
                Ok(Box::new(s))
            }
            Self::HttpConnect {
                proxy_sa,
                https_sni: Some((sni, proxy_tls)),
                auth,
            } => {
                let auth_pair = auth.as_ref().map(|a| (a.username, a.password));
                let s = https_connect(
                    *proxy_sa, sni, target, auth_pair, proxy_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::HttpConnect {
                proxy_sa,
                https_sni: None,
                auth,
            } => {
                let s = http_connect(*proxy_sa, target, auth.clone(), timeout, protector).await?;
                Ok(Box::new(s))
            }
            Self::WssRelay {
                cfg,
                token,
                relay_tls,
                compat,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                    ProxyTarget::SocketAddr(sa) => {
                        let owned = sa.ip().to_string();
                        let ws = connect_wss_tcp_relay(
                            bootfi_transport::WssRelayConnectReq {
                                cfg,
                                target_host: &owned,
                                target_port: sa.port(),
                                auth_token: *token,
                                tls_profile: relay_tls,
                                compat,
                                edge_override: None,
                                outer_desync_override: None,
                                allow_cf_edge_discovery: true,
                                allow_outer_desync_cascade: false,
                                timeout,
                            },
                            protector,
                        )
                        .await?;
                        return Ok(Box::new(ws));
                    }
                };
                let ws = connect_wss_tcp_relay(
                    bootfi_transport::WssRelayConnectReq {
                        cfg,
                        target_host: t_host,
                        target_port: t_port,
                        auth_token: *token,
                        tls_profile: relay_tls,
                        compat,
                        edge_override: None,
                        outer_desync_override: None,
                        allow_cf_edge_discovery: true,
                        allow_outer_desync_cascade: false,
                        timeout,
                    },
                    protector,
                )
                .await?;
                Ok(Box::new(ws))
            }
            Self::XhttpRelay {
                cfg,
                token,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.as_str(), *port),
                    ProxyTarget::SocketAddr(sa) => {
                        let owned = sa.ip().to_string();
                        let s = bootfi_transport::connect_xhttp_relay(
                            bootfi_transport::XhttpRelayConnectReq {
                                cfg,
                                target_host: &owned,
                                target_port: sa.port(),
                                auth_token: *token,
                                tls_profile: relay_tls,
                                compat,
                                edge_override: None,
                                outer_desync_override: None,
                                allow_cf_edge_discovery: true,
                                allow_outer_desync_cascade: false,
                                timeout,
                            },
                            Arc::clone(protector),
                        )
                        .await?;
                        return Ok(Box::new(s));
                    }
                };
                let s = bootfi_transport::connect_xhttp_relay(
                    bootfi_transport::XhttpRelayConnectReq {
                        cfg,
                        target_host: t_host,
                        target_port: t_port,
                        auth_token: *token,
                        tls_profile: relay_tls,
                        compat,
                        edge_override: None,
                        outer_desync_override: None,
                        allow_cf_edge_discovery: true,
                        allow_outer_desync_cascade: false,
                        timeout,
                    },
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::Vless {
                cfg,
                uuid,
                relay_tls,
                compat,
                protector,
            } => {
                let (s, _) = bootfi_transport::connect_vless_stream(
                    bootfi_transport::VlessStreamConnectReq {
                        cfg,
                        uuid_str: uuid,
                        cmd: bootfi_transport::VlessCmd::Tcp,
                        target,
                        edge_override: None,
                        compat,
                        tls_profile: relay_tls,
                        timeout,
                    },
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::Hysteria2 {
                cfg,
                password,
                salamander_password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_hysteria2_tcp(
                    cfg,
                    password,
                    *salamander_password,
                    target,
                    relay_tls,
                    timeout,
                    protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::TrustTunnel {
                cfg,
                password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_trusttunnel(
                    cfg, *password, target, relay_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::AnyTls {
                cfg,
                password,
                relay_tls,
            } => {
                let s = bootfi_transport::connect_anytls_tcp(
                    cfg, password, target, relay_tls, timeout, protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::XdriveRelay {
                cfg,
                token,
                s3_secret,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let (s, _) = bootfi_transport::connect_xdrive_relay_with_secrets(
                    bootfi_transport::XdriveRelayConnectReq {
                        cfg,
                        target_host: &t_host,
                        target_port: t_port,
                        auth_token: *token,
                        s3_secret_key: *s3_secret,
                        tls_profile: relay_tls,
                        compat,
                        edge_override: None,
                        outer_desync_override: None,
                        allow_cf_edge_discovery: true,
                        allow_outer_desync_cascade: true,
                        timeout,
                    },
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::WasmTransport {
                cfg,
                token,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let (s, _) = bootfi_transport::connect_wasm_transport_with_arc(
                    bootfi_transport::WasmTransportConnectReq {
                        cfg,
                        target_host: &t_host,
                        target_port: t_port,
                        auth_token: *token,
                        tls_profile: relay_tls,
                        compat,
                        edge_override: None,
                        outer_desync_override: None,
                        allow_cf_edge_discovery: true,
                        allow_outer_desync_cascade: true,
                        timeout,
                    },
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::ProxyPool {
                node_id,
                pool_caches,
                cfg,
                source_token,
                vless_uuid,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let cache =
                    {
                        let mut map = pool_caches.lock();
                        Arc::clone(map.entry((*node_id).to_string()).or_insert_with(|| {
                            Arc::new(bootfi_transport::ProxyIpPoolCache::default())
                        }))
                    };
                let (s, _) = bootfi_transport::connect_proxy_pool_cached_with_secrets(
                    cache.as_ref(),
                    bootfi_transport::ProxyPoolConnectReq {
                        cfg,
                        target_host: &t_host,
                        target_port: t_port,
                        source_auth_token: *source_token,
                        vless_uuid: *vless_uuid,
                        tls_profile: relay_tls,
                        compat,
                        edge_override: None,
                        outer_desync_override: None,
                        timeout,
                    },
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::DnsTunnel {
                cfg,
                relay_tls,
                compat,
                protector,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let s = bootfi_transport::connect_dns_tunnel(
                    cfg,
                    &t_host,
                    t_port,
                    relay_tls,
                    compat,
                    timeout,
                    Arc::clone(protector),
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::WebRtcSfu {
                cfg,
                token,
                relay_tls,
                compat,
            } => {
                let (t_host, t_port) = match target {
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                };
                let s = bootfi_transport::connect_webrtc_sfu(
                    bootfi_transport::WebRtcSfuConnectReq {
                        cfg,
                        token: *token,
                        target_host: &t_host,
                        target_port: t_port,
                        tls_profile: relay_tls,
                        compat,
                        timeout,
                    },
                    protector,
                )
                .await?;
                Ok(Box::new(s))
            }
            Self::Plugin {
                cfg,
                secrets,
                registry,
            } => {
                let s = bootfi_transport::connect_plugin_transport_tcp(
                    Arc::clone(registry),
                    cfg,
                    target,
                    secrets,
                    timeout,
                )
                .await?;
                Ok(Box::new(s))
            }
        }
    }
}
