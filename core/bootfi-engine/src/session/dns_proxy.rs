use bootfi_model::DnsConfig;
use bootfi_transport::{
    resolve_dns_doh_over_stream, resolve_dns_dot_over_stream, resolve_dns_tcp_over_stream,
    socks5_udp_associate, ProxyTarget, SocketProtector, TlsClientProfile, TransportError,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

use super::caches::*;
use super::dns_plan::*;
use super::dns_proxy_transport::*;
use super::health_and_policy::*;

pub(super) struct ProxyDnsQuery<'a> {
    pub(super) dns_cfg: &'a DnsConfig,
    pub(super) query: &'a [u8],
    pub(super) fallback_dns: SocketAddr,
    pub(super) inner_tls: &'a TlsClientProfile,
    pub(super) timeout: Duration,
    pub(super) live_epoch: &'a AtomicU64,
    pub(super) expected_epoch: u64,
}

pub(super) async fn resolve_dns_plan_via_proxy(
    transport: ProxyDnsTransport<'_>,
    req: ProxyDnsQuery<'_>,
    protector: &dyn bootfi_transport::SocketProtector,
) -> DnsResolutionOutcome {
    let ProxyDnsQuery {
        dns_cfg,
        query,
        fallback_dns,
        inner_tls,
        timeout,
        live_epoch,
        expected_epoch,
    } = req;
    let (default_transport, default_label) = dns_transport_label(dns_cfg);
    let plan = build_dns_attempt_plan(dns_cfg, fallback_dns, true);
    let per_try_timeout = timeout.min(Duration::from_millis(2500));
    let remote_dns = transport.remote_dns();
    let mut last_err: Option<TransportError> = None;
    let mut last_fail_reason: Option<String> = None;

    for step in plan {
        if live_epoch.load(Ordering::Acquire) != expected_epoch {
            return DnsResolutionOutcome {
                result: Err(TransportError::Protocol(
                    "policy_or_network_changed".to_string(),
                )),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: Some("context_invalidated".to_string()),
            };
        }
        match step {
            DnsPlanStep::DoH {
                host,
                port,
                path,
                bootstrap_ips,
                is_backup,
                allow_system_bootstrap,
            } => {
                let target = match dns_proxy_target(
                    &host,
                    port,
                    &bootstrap_ips,
                    remote_dns,
                    allow_system_bootstrap,
                    per_try_timeout,
                    protector,
                )
                .await
                {
                    Ok(t) => t,
                    Err(err) => {
                        last_fail_reason =
                            Some(if matches!(err, TransportError::InvalidConfig(_)) {
                                "missing_bootstrap".to_string()
                            } else {
                                format!("{:?}", err.failure_class()).to_ascii_lowercase()
                            });
                        last_err = Some(err);
                        continue;
                    }
                };
                match transport
                    .open_stream(&target, per_try_timeout, protector)
                    .await
                {
                    Ok(stream) => match resolve_dns_doh_over_stream(
                        stream,
                        &host,
                        &path,
                        query,
                        inner_tls,
                        per_try_timeout,
                    )
                    .await
                    {
                        Ok(resp) => {
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: if is_backup {
                                    last_fail_reason
                                        .or_else(|| Some("primary_unavailable".to_string()))
                                } else {
                                    None
                                },
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            return DnsResolutionOutcome {
                                result: Err(err),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: Some("tls_cert_error".to_string()),
                            };
                        }
                        Err(err) => {
                            last_fail_reason =
                                Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                            last_err = Some(err);
                        }
                    },
                    Err(err @ TransportError::TlsCert(_)) => {
                        return DnsResolutionOutcome {
                            result: Err(err),
                            transport: "doh",
                            provider_label: host,
                            using_fallback: is_backup,
                            fallback_reason: Some("tls_cert_error".to_string()),
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
            DnsPlanStep::DoT {
                host,
                port,
                bootstrap_ips,
                allow_system_bootstrap,
            } => {
                let target = match dns_proxy_target(
                    &host,
                    port,
                    &bootstrap_ips,
                    remote_dns,
                    allow_system_bootstrap,
                    per_try_timeout,
                    protector,
                )
                .await
                {
                    Ok(t) => t,
                    Err(err) => {
                        last_fail_reason =
                            Some(if matches!(err, TransportError::InvalidConfig(_)) {
                                "missing_bootstrap".to_string()
                            } else {
                                format!("{:?}", err.failure_class()).to_ascii_lowercase()
                            });
                        last_err = Some(err);
                        continue;
                    }
                };
                match transport
                    .open_stream(&target, per_try_timeout, protector)
                    .await
                {
                    Ok(stream) => {
                        match resolve_dns_dot_over_stream(
                            stream,
                            &host,
                            query,
                            inner_tls,
                            per_try_timeout,
                        )
                        .await
                        {
                            Ok(resp) => {
                                return DnsResolutionOutcome {
                                    result: Ok(resp),
                                    transport: "dot",
                                    provider_label: host,
                                    using_fallback: false,
                                    fallback_reason: None,
                                };
                            }
                            Err(err @ TransportError::TlsCert(_)) => {
                                return DnsResolutionOutcome {
                                    result: Err(err),
                                    transport: "dot",
                                    provider_label: host,
                                    using_fallback: false,
                                    fallback_reason: Some("tls_cert_error".to_string()),
                                };
                            }
                            Err(err) => {
                                last_fail_reason =
                                    Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                                last_err = Some(err);
                            }
                        }
                    }
                    Err(err @ TransportError::TlsCert(_)) => {
                        return DnsResolutionOutcome {
                            result: Err(err),
                            transport: "dot",
                            provider_label: host,
                            using_fallback: false,
                            fallback_reason: Some("tls_cert_error".to_string()),
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
            DnsPlanStep::PlainUdp { server, is_backup } => {
                let step_res = match &transport {
                    ProxyDnsTransport::Socks5 {
                        proxy_sa,
                        auth,
                        udp_associate: true,
                        ..
                    } => {
                        match socks5_udp_associate(
                            *proxy_sa,
                            auth.clone(),
                            per_try_timeout,
                            protector,
                        )
                        .await
                        {
                            Ok(sess) => {
                                if let Err(e) =
                                    sess.send_to(&ProxyTarget::SocketAddr(server), query).await
                                {
                                    Err(e)
                                } else {
                                    let mut buf = vec![0u8; 65_535];
                                    match tokio::time::timeout(
                                        per_try_timeout,
                                        sess.recv_from(&mut buf),
                                    )
                                    .await
                                    {
                                        Ok(Ok((_, n))) => Ok(buf[..n].to_vec()),
                                        Ok(Err(e)) => Err(e),
                                        Err(_) => Err(TransportError::Timeout(
                                            "SOCKS5 DNS timeout".to_string(),
                                        )),
                                    }
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    _ => match transport
                        .open_stream(&ProxyTarget::SocketAddr(server), per_try_timeout, protector)
                        .await
                    {
                        Ok(mut stream) => {
                            resolve_dns_tcp_over_stream(&mut stream, query, per_try_timeout).await
                        }
                        Err(e) => Err(e),
                    },
                };
                match step_res {
                    Ok(resp) => {
                        return DnsResolutionOutcome {
                            result: Ok(resp),
                            transport: if is_backup {
                                "plain_udp_fallback"
                            } else {
                                default_transport
                            },
                            provider_label: server.ip().to_string(),
                            using_fallback: is_backup,
                            fallback_reason: if is_backup {
                                last_fail_reason
                                    .or_else(|| Some("encrypted_dns_unavailable".to_string()))
                            } else {
                                None
                            },
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
        }
    }

    DnsResolutionOutcome {
        result: Err(last_err.unwrap_or_else(TransportError::node_unavailable_stub)),
        transport: default_transport,
        provider_label: default_label,
        using_fallback: false,
        fallback_reason: last_fail_reason,
    }
}

pub(super) trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

pub(super) async fn dns_proxy_target(
    host: &str,
    port: u16,
    bootstrap_ips: &[String],
    remote_dns: bool,
    allow_system_bootstrap: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<ProxyTarget, TransportError> {
    if let Some(ip) = bootstrap_ips.iter().find_map(|s| s.parse::<IpAddr>().ok()) {
        return Ok(ProxyTarget::SocketAddr(SocketAddr::new(ip, port)));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ProxyTarget::SocketAddr(SocketAddr::new(ip, port)));
    }
    if remote_dns {
        return Ok(ProxyTarget::Domain {
            host: host.to_string(),
            port,
        });
    }
    if !allow_system_bootstrap {
        return Err(TransportError::InvalidConfig(
            "strict_dns_missing_bootstrap".to_string(),
        ));
    }
    let sa = resolve_host_port(
        host,
        port,
        ResolveHostOpts {
            allow_ipv6: true,
            prefer_ipv4: false,
            allow_os_fallback: allow_system_bootstrap,
            allow_private_literal: false,
        },
        timeout,
        protector,
    )
    .await
    .ok_or_else(TransportError::node_unavailable_stub)?;
    Ok(ProxyTarget::SocketAddr(sa))
}
