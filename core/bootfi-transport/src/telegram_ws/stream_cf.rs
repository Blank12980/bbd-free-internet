use crate::cloudflare_edge::{CLOUDFLARE_ALT_HTTPS_PORTS, CLOUDFLARE_ALT_HTTP_PORTS};
use crate::error::TransportError;
use crate::local_compat::{
    strategy_tcp_mss, strategy_tcp_window_clamp, DesyncFirstWriteStream, DesyncStrategy,
};
use crate::socket::{connect_tcp_protected_with_opts, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::LocalCompatProfile;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::cf_pool::*;
use super::cf_probe::*;
use super::gateway_cache::*;
use super::stream::TelegramWsStream;
use super::ws_protocol::*;

pub(super) struct CfProxySingleArgs<'a> {
    pub(super) edge_ip: IpAddr,
    pub(super) port: u16,
    pub(super) base_domain: &'a str,
    pub(super) host_header: &'a str,
    pub(super) use_tls: bool,
    pub(super) strat_opt: Option<DesyncStrategy>,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) tls_profile: &'a TlsClientProfile,
    pub(super) timeout: Duration,
    pub(super) protector: &'a dyn SocketProtector,
}

impl TelegramWsStream {
    pub(super) async fn connect_cf_proxy_single(
        args: CfProxySingleArgs<'_>,
    ) -> Result<Self, TransportError> {
        let CfProxySingleArgs {
            edge_ip,
            port,
            base_domain,
            host_header,
            use_tls,
            strat_opt,
            compat,
            tls_profile,
            timeout,
            protector,
        } = args;
        let target = SocketAddr::new(edge_ip, port);
        let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
        let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);

        if !use_tls {
            let tcp =
                connect_tcp_protected_with_opts(target, timeout, protector, true, mss, win_clamp)
                    .await?;
            let mut cf_compat = compat.clone();
            if strat_opt.is_some() {
                cf_compat.http_host_mix = true;
            }
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, cf_compat, strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut transport = WsTransportStream::Plain(stream);
            match send_ws_upgrade_handshake_with_opts(
                &mut transport,
                host_header,
                "/apiws",
                None,
                false,
                timeout,
            )
            .await?
            {
                WsUpgradeOutcome::Upgraded(leftover) => {
                    return Ok(Self {
                        transport,
                        read_buf: leftover,
                        frag_buf: Vec::new(),
                        expecting_cont: false,
                    });
                }
                WsUpgradeOutcome::RedirectHost(h) => {
                    return Err(TransportError::Protocol(format!(
                        "CF proxy WS redirected to {h}"
                    )));
                }
            }
        }

        // Split-SNI WSS/443: verified TLS SNI = base_domain (classical curves first), HTTP Host = kws{dc}.{base_domain}
        let mut last_tls_err = None;
        for classical in [true, false] {
            let tcp =
                connect_tcp_protected_with_opts(target, timeout, protector, true, mss, win_clamp)
                    .await?;
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut cf_tls = tls_profile.clone();
            cf_tls.classical_curves_only = classical;
            cf_tls.alpn_http11 = true;

            match connect_tls_stream(stream, base_domain, &cf_tls, timeout).await {
                Ok(tls) => {
                    let mut transport = WsTransportStream::Tls(Box::new(tls));
                    match send_ws_upgrade_handshake_with_opts(
                        &mut transport,
                        host_header,
                        "/apiws",
                        None,
                        false,
                        timeout,
                    )
                    .await?
                    {
                        WsUpgradeOutcome::Upgraded(leftover) => {
                            return Ok(Self {
                                transport,
                                read_buf: leftover,
                                frag_buf: Vec::new(),
                                expecting_cont: false,
                            });
                        }
                        WsUpgradeOutcome::RedirectHost(h) => {
                            return Err(TransportError::Protocol(format!(
                                "CF proxy WSS redirected to {h}"
                            )));
                        }
                    }
                }
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => {
                    last_tls_err = Some(e);
                }
            }
        }

        Err(last_tls_err
            .unwrap_or_else(|| TransportError::Protocol("CF proxy TLS failed".to_string())))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn connect_cf_proxy_pool(
        dc_id: u8,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
    ) -> Result<(Self, WsRouteWinner), TransportError> {
        let pool = global_cf_proxy_pool();
        let candidates = pool.select_candidates(dc_id, &compat.telegram_cf_proxy_domains);
        if candidates.is_empty() {
            return Err(TransportError::Protocol(
                "No Cloudflare proxy domains configured".to_string(),
            ));
        }

        let per_try = timeout
            .max(Duration::from_millis(1800))
            .min(Duration::from_millis(2600));
        let mut last_err = TransportError::Protocol("CF proxy dial failed".to_string());

        let mut resolved_candidates: Vec<(String, String, IpAddr)> = Vec::with_capacity(4);
        for (idx, (domain, is_manual)) in candidates.into_iter().take(4).enumerate() {
            let host = cf_proxy_host(dc_id, &domain);
            let edges =
                resolve_cf_proxy_edges(&domain, &host, is_manual, idx, tls_profile, protector)
                    .await;
            if let Some(&edge_ip) = edges.first() {
                resolved_candidates.push((domain, host, edge_ip));
            } else {
                pool.record_failure(dc_id, &domain, CfFailureKind::Dns);
            }
        }

        // Phase 1: Try plain WS/80 (and official CF HTTP alt ports via clean-edge discovery)
        // across all candidates first, then HTTP Host split/OOB, so one rate-limited domain
        // never stalls on TLS/443 before trying WS on the next clean edge.
        let mut hard_failed: Vec<(String, CfFailureKind)> = Vec::new();
        if compat.telegram_cf_proxy_ws80 {
            let http_candidates = map_cf_edge_targets(
                &resolved_candidates,
                &CLOUDFLARE_ALT_HTTP_PORTS,
                80,
                protector,
            )
            .await;

            for (domain, host, edge_ip, port) in &http_candidates {
                let started = Instant::now();
                match Self::connect_cf_proxy_single(CfProxySingleArgs {
                    edge_ip: *edge_ip,
                    port: *port,
                    base_domain: domain,
                    host_header: host,
                    use_tls: false,
                    strat_opt: None,
                    compat,
                    tls_profile,
                    timeout: per_try,
                    protector,
                })
                .await
                {
                    Ok(ws) => {
                        pool.record_success(dc_id, domain, started.elapsed().as_millis() as u32);
                        return Ok((
                            ws,
                            WsRouteWinner::CfProxy {
                                domain: domain.clone(),
                                edge_ip: *edge_ip,
                                port: *port,
                                use_tls: false,
                                strategy: None,
                            },
                        ));
                    }
                    Err(e) => {
                        let kind = classify_cf_failure(&e);
                        if matches!(
                            kind,
                            CfFailureKind::RateLimit429
                                | CfFailureKind::Forbidden403
                                | CfFailureKind::Server5xx
                        ) {
                            pool.record_failure(dc_id, domain, kind);
                            hard_failed.push((domain.clone(), kind));
                        }
                        last_err = e;
                    }
                }
            }

            if use_desync {
                for strat in [DesyncStrategy::RawSplitSni, DesyncStrategy::RawOobSni] {
                    for (domain, host, edge_ip, port) in http_candidates.iter().take(2) {
                        if hard_failed.iter().any(|(d, _)| d == domain) {
                            continue;
                        }
                        let started = Instant::now();
                        if let Ok(ws) = Self::connect_cf_proxy_single(CfProxySingleArgs {
                            edge_ip: *edge_ip,
                            port: *port,
                            base_domain: domain,
                            host_header: host,
                            use_tls: false,
                            strat_opt: Some(strat),
                            compat,
                            tls_profile,
                            timeout: per_try,
                            protector,
                        })
                        .await
                        {
                            pool.record_success(
                                dc_id,
                                domain,
                                started.elapsed().as_millis() as u32,
                            );
                            return Ok((
                                ws,
                                WsRouteWinner::CfProxy {
                                    domain: domain.clone(),
                                    edge_ip: *edge_ip,
                                    port: *port,
                                    use_tls: false,
                                    strategy: Some(strat),
                                },
                            ));
                        }
                    }
                }
            }
        }

        // Phase 2: Split-SNI WSS across clean edges and official HTTPS proxy ports (verified cert against base_domain)
        let https_slice = &resolved_candidates[..resolved_candidates.len().min(2)];
        let https_candidates =
            map_cf_edge_targets(https_slice, &CLOUDFLARE_ALT_HTTPS_PORTS, 443, protector).await;

        let tls_strats: Vec<Option<DesyncStrategy>> = if use_desync {
            vec![
                None,
                Some(DesyncStrategy::Split1OobSni),
                Some(DesyncStrategy::RawOobSni),
                Some(DesyncStrategy::RawSplitSni),
            ]
        } else {
            vec![None]
        };
        for (domain, host, edge_ip, port) in https_candidates {
            if hard_failed.iter().any(|(d, _)| d == &domain) {
                continue;
            }
            for &strat_opt in &tls_strats {
                let started = Instant::now();
                match Self::connect_cf_proxy_single(CfProxySingleArgs {
                    edge_ip,
                    port,
                    base_domain: &domain,
                    host_header: &host,
                    use_tls: true,
                    strat_opt,
                    compat,
                    tls_profile,
                    timeout: per_try,
                    protector,
                })
                .await
                {
                    Ok(ws) => {
                        pool.record_success(dc_id, &domain, started.elapsed().as_millis() as u32);
                        return Ok((
                            ws,
                            WsRouteWinner::CfProxy {
                                domain,
                                edge_ip,
                                port,
                                use_tls: true,
                                strategy: strat_opt,
                            },
                        ));
                    }
                    Err(e) => {
                        let stop_domain = matches!(e, TransportError::TlsCert(_));
                        last_err = e;
                        if stop_domain {
                            break;
                        }
                    }
                }
            }
            pool.record_failure(dc_id, &domain, classify_cf_failure(&last_err));
        }

        Err(last_err)
    }
}
