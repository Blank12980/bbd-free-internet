use bootfi_model::{
    is_private_or_lan_ip, DnsConfig, LocalCompatProfile, NetworkGeneration, NodeConfig, NodeId,
    NodeKind, PolicyVersion, SecretBundle,
};
use bootfi_transport::{ProxyAuth, SharedProtector, TlsClientProfile, TransportError};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use super::caches::*;
use super::dns_plan::*;
use super::dns_proxy::*;
use super::dns_proxy_transport::*;
use super::dns_resolve_direct::*;
use super::health_and_policy::*;

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) async fn resolve_dns_over_node_checked(
    node: &NodeConfig,
    dns_cfg: &DnsConfig,
    query: &[u8],
    fallback_dns: SocketAddr,
    secrets: &SecretBundle,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    net_gen: NetworkGeneration,
    policy_ver: PolicyVersion,
    doh_cache: &DohWinnerCache,
    pool_caches: &Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    protector: SharedProtector,
) -> DnsResolutionOutcome {
    let empty_registry = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    resolve_dns_over_node_checked_with_plugins(
        node,
        dns_cfg,
        query,
        fallback_dns,
        secrets,
        timeout,
        extra_roots,
        net_gen,
        policy_ver,
        doh_cache,
        pool_caches,
        &empty_registry,
        live_epoch,
        expected_epoch,
        true,
        protector,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_dns_over_node_checked_with_plugins(
    node: &NodeConfig,
    dns_cfg: &DnsConfig,
    query: &[u8],
    fallback_dns: SocketAddr,
    secrets: &SecretBundle,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    net_gen: NetworkGeneration,
    policy_ver: PolicyVersion,
    doh_cache: &DohWinnerCache,
    pool_caches: &Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>>,
    plugin_registry: &Arc<bootfi_plugin_host::PluginRegistry>,
    live_epoch: &AtomicU64,
    expected_epoch: u64,
    allow_ipv6: bool,
    protector: SharedProtector,
) -> DnsResolutionOutcome {
    let tls = TlsClientProfile {
        classical_curves_only: false,
        extra_roots_pem: extra_roots.to_vec(),
        ..TlsClientProfile::default()
    };
    let prot_ref = protector.as_ref();
    let (default_transport, default_label) = dns_transport_label(dns_cfg);
    let dns_fp = dns_cfg.config_fingerprint();

    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => {
            resolve_dns_direct_or_compat(DirectDnsArgs {
                node,
                dns_cfg,
                query,
                fallback_dns,
                secrets,
                timeout,
                tls: &tls,
                net_gen,
                policy_ver,
                doh_cache,
                live_epoch,
                expected_epoch,
                allow_ipv6,
                protector: &protector,
                prot_ref,
                default_transport,
                default_label,
                dns_fp,
            })
            .await
        }
        NodeKind::Socks5(s5) => {
            let proxy_sa = match resolve_host_port(
                &s5.host,
                s5.port,
                s5.allow_ipv6,
                false,
                !is_strict_dns_config(dns_cfg),
                true,
                timeout,
                prot_ref,
            )
            .await
            {
                Some(sa) => sa,
                None => {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::node_unavailable_stub()),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("proxy_unreachable".to_string()),
                    };
                }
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
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Socks5 {
                    proxy_sa,
                    auth,
                    udp_associate: s5.udp_associate,
                    remote_dns: s5.remote_dns,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::HttpProxy(hp) => {
            let proxy_sa = match resolve_host_port(
                &hp.host,
                hp.port,
                hp.allow_ipv6,
                false,
                !is_strict_dns_config(dns_cfg),
                true,
                timeout,
                prot_ref,
            )
            .await
            {
                Some(sa) => sa,
                None => {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::node_unavailable_stub()),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("proxy_unreachable".to_string()),
                    };
                }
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
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::HttpConnect {
                    proxy_sa,
                    https_sni: None,
                    auth,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::HttpsProxy(hsp) => {
            let proxy_sa = match resolve_host_port(
                &hsp.host,
                hsp.port,
                hsp.allow_ipv6,
                false,
                !is_strict_dns_config(dns_cfg),
                true,
                timeout,
                prot_ref,
            )
            .await
            {
                Some(sa) => sa,
                None => {
                    return DnsResolutionOutcome {
                        result: Err(TransportError::node_unavailable_stub()),
                        transport: default_transport,
                        provider_label: default_label,
                        using_fallback: false,
                        fallback_reason: Some("proxy_unreachable".to_string()),
                    };
                }
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let pw = hsp
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose())
                .unwrap_or("");
            let auth = hsp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
                allow_plaintext_auth: true,
            });
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::HttpConnect {
                    proxy_sa,
                    https_sni: Some((sni, &tls)),
                    auth,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WireGuard(_) => DnsResolutionOutcome {
            result: Err(TransportError::UdpUnsupported),
            transport: default_transport,
            provider_label: default_label,
            using_fallback: false,
            fallback_reason: None,
        },
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: wr.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WssRelay {
                    cfg: wr,
                    token,
                    relay_tls: &tls,
                    compat,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: xr.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::XhttpRelay {
                    cfg: xr,
                    token,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Vless(v) => {
            let Some(uuid) = secrets.get(&v.uuid_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing VLESS UUID secret".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            let compat = LocalCompatProfile {
                desync_mode: v.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Vless {
                    cfg: v,
                    uuid,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Hysteria2(h2) => {
            let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing Hysteria2 password".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Hysteria2 {
                    cfg: h2,
                    password: pw,
                    salamander_password: sal,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::TrustTunnel {
                    cfg: tt,
                    password: pw,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::AnyTls(at) => {
            let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) else {
                return DnsResolutionOutcome {
                    result: Err(TransportError::Auth("Missing AnyTLS password".into())),
                    transport: default_transport,
                    provider_label: default_label,
                    using_fallback: false,
                    fallback_reason: None,
                };
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::AnyTls {
                    cfg: at,
                    password: pw,
                    relay_tls: &tls,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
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
            let compat = LocalCompatProfile {
                desync_mode: xd.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::XdriveRelay {
                    cfg: xd,
                    token,
                    s3_secret,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: wt.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WasmTransport {
                    cfg: wt,
                    token,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::ProxyPool(pp) => {
            let source_token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile {
                desync_mode: pp.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::ProxyPool {
                    node_id: &node.id,
                    pool_caches: Arc::clone(pool_caches),
                    cfg: pp,
                    source_token,
                    vless_uuid,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::DnsTunnel(dt) => {
            let compat = LocalCompatProfile {
                desync_mode: dt.desync_mode,
                ..LocalCompatProfile::default()
            };
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::DnsTunnel {
                    cfg: dt,
                    relay_tls: &tls,
                    compat,
                    protector: Arc::clone(&protector),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::WebRtcSfu(sfu) => {
            let token = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let compat = LocalCompatProfile::default();
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::WebRtcSfu {
                    cfg: sfu,
                    token,
                    relay_tls: &tls,
                    compat,
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::Warp(w) if w.mode == bootfi_model::WarpMode::MasqueH3 => {
            let target_dns = if is_private_or_lan_ip(fallback_dns.ip()) {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
            } else {
                fallback_dns
            };
            let res = async {
                let mut tun = {
                    let remote = bootfi_transport::wss_relay::resolve_public_host_protected(
                        &w.endpoint_host,
                        w.endpoint_port,
                        w.allow_ipv6,
                        timeout,
                        prot_ref,
                    )
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(TransportError::node_unavailable_stub)?;
                    let sni = warp_masque_sni(&w.endpoint_host);
                    bootfi_transport::masque::connect_udp_h3(
                        remote, sni, target_dns, None, &tls, timeout, prot_ref,
                    )
                    .await?
                };
                tun.send(query).await?;
                tokio::time::timeout(timeout, tun.recv())
                    .await
                    .map_err(|_| TransportError::Timeout("WARP MASQUE DNS timed out".into()))?
                    .map(|b| b.to_vec())
            }
            .await;
            DnsResolutionOutcome {
                result: res,
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: None,
            }
        }
        NodeKind::Plugin(pl) => {
            resolve_dns_plan_via_proxy(
                ProxyDnsTransport::Plugin {
                    cfg: pl,
                    secrets,
                    registry: Arc::clone(plugin_registry),
                },
                dns_cfg,
                query,
                fallback_dns,
                &tls,
                timeout,
                live_epoch,
                expected_epoch,
                prot_ref,
            )
            .await
        }
        NodeKind::TurnRelay(_) | NodeKind::Warp(_) => DnsResolutionOutcome {
            result: Err(TransportError::UdpUnsupported),
            transport: default_transport,
            provider_label: default_label,
            using_fallback: false,
            fallback_reason: None,
        },
    }
}
