use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, is_cloudflare_ip, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::proxy::{
    http_connect, http_connect_with_compat, https_connect, https_connect_with_desync,
    socks5_connect, ProxyAuth, ProxyTarget,
};
use crate::socket::SharedProtector;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wss_relay::AsyncIoStream;
use bootfi_model::{
    is_private_or_lan_ip, BlockRootCause, LocalCompatProfile, NodeConfig, NodeKind, SecretBundle,
};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::external_dial::{probe_relay_node_layered, ExternalNodeProbeReq};
use super::http_l7::{probe_tls_http_l7, L7ProbeOutcome, L7ProbeSpec};
use super::smart_dns::resolve_node_ip;

/// Result metadata when an external proxy or WSS relay unlocks Layer 3 (optionally stacked
/// atop Layer 1 clean-edge IP/port override and Layer 2 outer DPI desync).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalProbeSuccess {
    pub rtt_ms: u32,
    pub used_relay: bool,
    pub used_outer_desync: Option<DesyncStrategy>,
    pub used_edge_ip: Option<IpAddr>,
    pub used_edge_port: Option<u16>,
    pub used_cf_edge: bool,
}

/// Classified failure from trying an external proxy or WSS relay node so the lock-picker can
/// tell apart Layer 1 (outer unreachable), Layer 2 (outer TLS/DPI), proxy auth, and Layer 3 (inner response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalProbeError {
    OuterUnreachable(String),
    OuterAuth(String),
    OuterTlsOrDpi(String),
    InnerGeoBlocked(String),
    InnerWafBlocked(String),
    InnerServiceResponse {
        http_status: Option<u16>,
        retry_after: Option<String>,
        root_cause: BlockRootCause,
        detail: String,
    },
    InnerOther(String),
}

impl ExternalProbeError {
    pub fn into_message(self) -> String {
        match self {
            Self::OuterUnreachable(m)
            | Self::OuterAuth(m)
            | Self::OuterTlsOrDpi(m)
            | Self::InnerGeoBlocked(m)
            | Self::InnerWafBlocked(m)
            | Self::InnerServiceResponse { detail: m, .. }
            | Self::InnerOther(m) => m,
        }
    }
}

pub(super) const OUTER_HTTPS_PROXY_DESYNC_CASCADE: [DesyncStrategy; 6] = [
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::EarlyName,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
];

pub(super) fn classify_inner_l7_err(outcome: &L7ProbeOutcome) -> ExternalProbeError {
    match outcome.root_cause {
        BlockRootCause::ServiceGeoBlocked => {
            ExternalProbeError::InnerGeoBlocked(outcome.detail.clone())
        }
        BlockRootCause::ServiceWafChallenge => {
            ExternalProbeError::InnerWafBlocked(outcome.detail.clone())
        }
        BlockRootCause::ServiceRateLimited
        | BlockRootCause::ServiceOutage
        | BlockRootCause::ServiceAccessDenied => ExternalProbeError::InnerServiceResponse {
            http_status: outcome.http_status,
            retry_after: outcome.retry_after.clone(),
            root_cause: outcome.root_cause,
            detail: outcome.detail.clone(),
        },
        _ => ExternalProbeError::InnerOther(outcome.detail.clone()),
    }
}

pub(super) fn classify_outer_transport_err(err: TransportError) -> ExternalProbeError {
    match err {
        TransportError::Timeout(m) => ExternalProbeError::OuterTlsOrDpi(m),
        TransportError::Auth(m) => ExternalProbeError::OuterAuth(m),
        TransportError::TlsCert(m) => ExternalProbeError::OuterUnreachable(m),
        TransportError::Io(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
            ) =>
        {
            ExternalProbeError::OuterUnreachable(e.to_string())
        }
        other => ExternalProbeError::OuterTlsOrDpi(other.to_string()),
    }
}

/// Layered probe through a user-configured external proxy or WSS relay node:
/// - Applies optional Layer 1 clean-edge IP/port override (and CF clean-edge discovery)
/// - Applies optional Layer 2 outer DPI desync (or bounded cascade on `HttpsProxy` / `WssRelay` / `HttpProxy`)
/// - Verifies inner TLS + L7 target response (including geo/WAF markers and 20 KB body check)
pub async fn probe_target_via_external_node_layered(
    req: ExternalNodeProbeReq<'_>,
    protector: SharedProtector,
) -> Result<ExternalProbeSuccess, ExternalProbeError> {
    let ExternalNodeProbeReq {
        node,
        secrets,
        bootstrap_doh,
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
    let proxy_target = ProxyTarget::Domain {
        host: target_host.to_string(),
        port: target_port,
    };

    match &node.kind {
        NodeKind::Socks5(s5) => {
            let addr = match edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                Some(ov) => ov,
                None => resolve_node_ip(&s5.host, s5.port, bootstrap_doh, protector.as_ref())
                    .await
                    .ok_or_else(|| {
                        ExternalProbeError::OuterUnreachable("proxy_dns_failed".to_string())
                    })?,
            };
            let used_edge = edge_override.is_some_and(|ov| ov == addr);
            let pw = s5
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let auth = match (s5.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some(ProxyAuth {
                    username: u,
                    password: p,
                    allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
                }),
                _ => None,
            };
            let tcp = socks5_connect(addr, &proxy_target, auth, timeout, protector.as_ref())
                .await
                .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: false,
                    used_outer_desync: None,
                    used_edge_ip: used_edge.then_some(addr.ip()),
                    used_edge_port: used_edge.then_some(addr.port()),
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::HttpProxy(hp) => {
            let addr = match edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                Some(ov) => ov,
                None => resolve_node_ip(&hp.host, hp.port, bootstrap_doh, protector.as_ref())
                    .await
                    .ok_or_else(|| {
                        ExternalProbeError::OuterUnreachable("proxy_dns_failed".to_string())
                    })?,
            };
            let used_edge = edge_override.is_some_and(|ov| ov == addr);
            let pw = hp
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let make_auth = || match (hp.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some(ProxyAuth {
                    username: u,
                    password: p,
                    allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
                }),
                _ => None,
            };
            let (tcp, used_outer_desync) = match outer_desync_hint {
                Some(strat) => {
                    let s = http_connect_with_compat(
                        addr,
                        &proxy_target,
                        make_auth(),
                        compat,
                        Some(strat),
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                    .map_err(classify_outer_transport_err)?;
                    (s, Some(strat))
                }
                None => {
                    match http_connect(
                        addr,
                        &proxy_target,
                        make_auth(),
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(s) => (s, None),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(first_err) if allow_outer_desync_cascade => {
                            let strat = DesyncStrategy::RawSplitSni;
                            let s = http_connect_with_compat(
                                addr,
                                &proxy_target,
                                make_auth(),
                                compat,
                                Some(strat),
                                timeout,
                                protector.as_ref(),
                            )
                            .await
                            .map_err(|retry_err| match retry_err {
                                auth_err @ TransportError::Auth(_) => {
                                    ExternalProbeError::OuterAuth(auth_err.to_string())
                                }
                                _ => classify_outer_transport_err(first_err),
                            })?;
                            (s, Some(strat))
                        }
                        Err(e) => return Err(classify_outer_transport_err(e)),
                    }
                }
            };
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: false,
                    used_outer_desync,
                    used_edge_ip: used_edge.then_some(addr.ip()),
                    used_edge_port: used_edge.then_some(addr.port()),
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            let mut candidate_addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(4);
            if let Some(ov) = edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                candidate_addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
            }
            if let Some(resolved) =
                resolve_node_ip(&hsp.host, hsp.port, bootstrap_doh, protector.as_ref()).await
            {
                if candidate_addrs.iter().all(|(sa, _, _)| *sa != resolved) {
                    candidate_addrs.push((resolved, false, false));
                }
            }
            if candidate_addrs.is_empty() {
                return Err(ExternalProbeError::OuterUnreachable(
                    "proxy_dns_failed".to_string(),
                ));
            }
            let pw = hsp
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let auth = match (hsp.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some((u, p)),
                _ => None,
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let outer_tls = TlsClientProfile {
                classical_curves_only: hsp.allow_classical_curves_fallback,
                ..TlsClientProfile::default()
            };

            let mut last_outer_err =
                ExternalProbeError::OuterUnreachable("proxy_unreachable".to_string());
            let mut cf_done = false;
            let mut idx = 0usize;
            let cascade_deadline =
                tokio::time::Instant::now() + timeout.max(Duration::from_millis(1200));
            while idx < candidate_addrs.len() && idx < 4 {
                let rem = cascade_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step_timeout = timeout.min(rem);
                let (addr, is_edge, is_cf_edge) = candidate_addrs[idx];
                idx += 1;
                let mut tunnel_opt: Option<(Box<dyn AsyncIoStream>, Option<DesyncStrategy>)> = None;

                if let Some(strat) = outer_desync_hint {
                    match https_connect_with_desync(
                        crate::proxy::HttpsDesyncConnectReq {
                            proxy_addr: addr,
                            sni_host: sni,
                            target: &proxy_target,
                            auth,
                            tls_profile: &outer_tls,
                            compat,
                            strategy: strat,
                            timeout: step_timeout,
                        },
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(t) => tunnel_opt = Some((Box::new(t), Some(strat))),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(e @ TransportError::TlsCert(_)) => {
                            return Err(ExternalProbeError::OuterUnreachable(e.to_string()));
                        }
                        Err(e) => last_outer_err = classify_outer_transport_err(e),
                    }
                } else {
                    match https_connect(
                        addr,
                        sni,
                        &proxy_target,
                        auth,
                        &outer_tls,
                        step_timeout,
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(t) => tunnel_opt = Some((Box::new(t), None)),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(e @ TransportError::TlsCert(_)) => {
                            return Err(ExternalProbeError::OuterUnreachable(e.to_string()));
                        }
                        Err(first_err) => {
                            last_outer_err = classify_outer_transport_err(first_err);
                            if allow_outer_desync_cascade {
                                for &strat in &OUTER_HTTPS_PROXY_DESYNC_CASCADE {
                                    let crem = cascade_deadline
                                        .saturating_duration_since(tokio::time::Instant::now());
                                    if crem.is_zero() {
                                        break;
                                    }
                                    match https_connect_with_desync(
                                        crate::proxy::HttpsDesyncConnectReq {
                                            proxy_addr: addr,
                                            sni_host: sni,
                                            target: &proxy_target,
                                            auth,
                                            tls_profile: &outer_tls,
                                            compat,
                                            strategy: strat,
                                            timeout: timeout.min(crem),
                                        },
                                        protector.as_ref(),
                                    )
                                    .await
                                    {
                                        Ok(t) => {
                                            tunnel_opt = Some((Box::new(t), Some(strat)));
                                            break;
                                        }
                                        Err(e @ TransportError::Auth(_)) => {
                                            return Err(ExternalProbeError::OuterAuth(
                                                e.to_string(),
                                            ));
                                        }
                                        Err(e @ TransportError::TlsCert(_)) => {
                                            return Err(ExternalProbeError::OuterUnreachable(
                                                e.to_string(),
                                            ));
                                        }
                                        Err(e) => last_outer_err = classify_outer_transport_err(e),
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some((tunnel, used_desync)) = tunnel_opt {
                    let mut inner_tls = connect_tls_stream(tunnel, target_host, &tls, timeout)
                        .await
                        .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
                    let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
                    if l7.ok {
                        return Ok(ExternalProbeSuccess {
                            rtt_ms: started.elapsed().as_millis() as u32,
                            used_relay: false,
                            used_outer_desync: used_desync,
                            used_edge_ip: is_edge.then_some(addr.ip()),
                            used_edge_port: is_edge.then_some(addr.port()),
                            used_cf_edge: is_cf_edge,
                        });
                    }
                    return Err(classify_inner_l7_err(&l7));
                }

                if idx == candidate_addrs.len()
                    && allow_cf_edge_discovery
                    && !cf_done
                    && is_cloudflare_ip(addr.ip())
                {
                    cf_done = true;
                    let discovered = discover_reachable_cloudflare_edge_with_ref(
                        Some(addr.ip()),
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        timeout.min(Duration::from_millis(1200)),
                        protector.as_ref(),
                    )
                    .await;
                    for edge in discovered.into_iter().take(2) {
                        if candidate_addrs.iter().all(|(sa, _, _)| *sa != edge) {
                            candidate_addrs.push((edge, true, true));
                        }
                    }
                }
            }
            Err(last_outer_err)
        }
        _ => {
            probe_relay_node_layered(
                ExternalNodeProbeReq {
                    node,
                    secrets,
                    bootstrap_doh,
                    compat,
                    target_host,
                    target_port,
                    l7_spec,
                    outer_desync_hint,
                    edge_override,
                    allow_outer_desync_cascade,
                    allow_cf_edge_discovery,
                    timeout,
                },
                protector,
            )
            .await
        }
    }
}

/// Basic target probe parameters for `probe_target_via_external_node`.
pub struct ExternalNodeSimpleProbeReq<'a> {
    pub node: &'a NodeConfig,
    pub secrets: &'a SecretBundle,
    pub bootstrap_doh: &'a [(SocketAddr, &'a str, &'a str)],
    pub target_host: &'a str,
    pub target_port: u16,
    pub l7_spec: &'a L7ProbeSpec,
    pub timeout: Duration,
}

/// Tests reachability & L7 unblocking of `(target_host, target_port)` through a user-configured external proxy or WSS relay node.
pub async fn probe_target_via_external_node(
    req: ExternalNodeSimpleProbeReq<'_>,
    protector: SharedProtector,
) -> Result<(u32, bool), String> {
    let compat = LocalCompatProfile::default();
    probe_target_via_external_node_layered(
        ExternalNodeProbeReq {
            node: req.node,
            secrets: req.secrets,
            bootstrap_doh: req.bootstrap_doh,
            compat: &compat,
            target_host: req.target_host,
            target_port: req.target_port,
            l7_spec: req.l7_spec,
            outer_desync_hint: None,
            edge_override: None,
            allow_outer_desync_cascade: false,
            allow_cf_edge_discovery: true,
            timeout: req.timeout,
        },
        protector,
    )
    .await
    .map(|ok| (ok.rtt_ms, ok.used_relay))
    .map_err(ExternalProbeError::into_message)
}
