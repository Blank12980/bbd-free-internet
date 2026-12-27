use super::ws_probe::ws_desync_candidates;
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
use super::stream::{TelegramWsConnectReq, TelegramWsStream};
use super::ws_protocol::*;

pub(super) struct TelegramSingleHostReq<'a> {
    pub(super) target: SocketAddr,
    pub(super) domain: &'a str,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) tls_profile: &'a TlsClientProfile,
    pub(super) timeout: Duration,
    pub(super) use_desync: bool,
    pub(super) preferred_strategy: Option<Option<DesyncStrategy>>,
}

pub(super) struct TelegramRelayEndpointReq<'a> {
    pub(super) relay: &'a TelegramWsRelayEndpoint,
    pub(super) target_domain: &'a str,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) tls_profile: &'a TlsClientProfile,
    pub(super) timeout: Duration,
    pub(super) use_desync: bool,
    pub(super) preferred: Option<(IpAddr, Option<DesyncStrategy>)>,
}

impl TelegramWsStream {
    pub(super) async fn connect_single_host(
        req: TelegramSingleHostReq<'_>,
        protector: &dyn SocketProtector,
    ) -> Result<
        (
            crate::TlsStream<MaybeDesyncStream>,
            WsUpgradeOutcome,
            Option<DesyncStrategy>,
        ),
        TransportError,
    > {
        let TelegramSingleHostReq {
            target,
            domain,
            compat,
            tls_profile,
            timeout,
            use_desync,
            preferred_strategy,
        } = req;
        let mut last_err = TransportError::Protocol("Telegram WS connection failed".to_string());
        let candidates = ws_desync_candidates(compat, preferred_strategy, use_desync);
        let per_try = timeout
            .max(Duration::from_millis(2000))
            .min(Duration::from_millis(2600));
        let host_deadline = tokio::time::Instant::now()
            + timeout.clamp(Duration::from_secs(6), Duration::from_secs(14));

        for strat_opt in candidates.into_iter().take(10) {
            let rem = host_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let try_timeout = per_try.min(rem);
            let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
            let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
            let tcp = match connect_tcp_protected_with_opts(
                target,
                try_timeout,
                protector,
                true,
                mss,
                win_clamp,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    break;
                }
            };
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut tls = match connect_tls_stream(stream, domain, tls_profile, try_timeout).await {
                Ok(t) => t,
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            match send_ws_upgrade_handshake(&mut tls, domain, try_timeout).await {
                Ok(outcome) => return Ok((tls, outcome, strat_opt)),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    pub async fn connect_with_winner(
        req: TelegramWsConnectReq<'_>,
        protector: &dyn SocketProtector,
    ) -> Result<(Self, WsRouteWinner, bool), TransportError> {
        let TelegramWsConnectReq {
            dst_ip,
            dc_id,
            is_media,
            compat,
            tls_profile,
            timeout,
            use_desync,
            skip_direct,
            preferred,
        } = req;
        let mut ws_tls = tls_profile.clone();
        ws_tls.alpn_http11 = true;
        let mut last_err = TransportError::Protocol("Telegram WS connection failed".to_string());
        let mut direct_tcp_blocked = skip_direct;

        // 0. Fast-path cached winner from previous flow in this network generation.
        let mut tried_custom_relay = false;
        match &preferred {
            Some(WsRouteWinner::CfProxy {
                domain,
                edge_ip,
                port,
                use_tls,
                strategy,
            }) if compat.telegram_cf_proxy_enabled => {
                if *use_tls || compat.telegram_cf_proxy_ws80 {
                    let host = cf_proxy_host(dc_id, domain);
                    let started = Instant::now();
                    match TelegramWsStream::connect_cf_proxy_single(
                        super::stream_cf::CfProxySingleArgs {
                            edge_ip: *edge_ip,
                            port: *port,
                            base_domain: domain,
                            host_header: &host,
                            use_tls: *use_tls,
                            strat_opt: *strategy,
                            compat,
                            tls_profile: &ws_tls,
                            timeout: timeout.min(Duration::from_millis(2400)),
                            protector,
                        },
                    )
                    .await
                    {
                        Ok(ws) => {
                            global_cf_proxy_pool().record_success(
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
                                    use_tls: *use_tls,
                                    strategy: *strategy,
                                },
                                direct_tcp_blocked,
                            ));
                        }
                        Err(e) => {
                            global_cf_proxy_pool().record_failure(
                                dc_id,
                                domain,
                                classify_cf_failure(&e),
                            );
                            last_err = e;
                        }
                    }
                }
            }
            Some(WsRouteWinner::CustomRelay { relay_ip, strategy }) => {
                if let Some(relay) = compat
                    .telegram_ws_relay_url
                    .as_deref()
                    .and_then(parse_telegram_ws_relay_url)
                {
                    tried_custom_relay = true;
                    let domains = Self::candidate_domains(dc_id, is_media);
                    if let Ok((ws, ip, used_strat)) = Self::connect_relay_endpoint(
                        TelegramRelayEndpointReq {
                            relay: &relay,
                            target_domain: &domains[0],
                            compat,
                            tls_profile: &ws_tls,
                            timeout,
                            use_desync,
                            preferred: Some((*relay_ip, *strategy)),
                        },
                        protector,
                    )
                    .await
                    {
                        return Ok((
                            ws,
                            WsRouteWinner::CustomRelay {
                                relay_ip: ip,
                                strategy: used_strat,
                            },
                            direct_tcp_blocked,
                        ));
                    }
                }
            }
            _ => {}
        }

        let domains = Self::candidate_domains(dc_id, is_media);

        // 1. Direct Telegram WS gateways with bounded concurrent TCP-443 reachability check (eliminates dead-IP hangs).
        if !skip_direct {
            let mut gateway_ips =
                candidate_gateway_ips_with_overrides(dc_id, dst_ip, &compat.telegram_dc_ips);
            let direct_pref = match &preferred {
                Some(WsRouteWinner::Direct { gw_ip, strategy }) => Some((*gw_ip, *strategy)),
                _ => None,
            };
            if let Some((pref_ip, _)) = direct_pref {
                if let Some(pos) = gateway_ips.iter().position(|&ip| ip == pref_ip) {
                    gateway_ips.remove(pos);
                }
                gateway_ips.insert(0, pref_ip);
            }

            let tcp_probe_timeout = Duration::from_millis(1300);
            let check_ip = |ip: Option<IpAddr>| async move {
                let ip = ip?;
                connect_tcp_protected_with_opts(
                    SocketAddr::new(ip, 443),
                    tcp_probe_timeout,
                    protector,
                    true,
                    None,
                    None,
                )
                .await
                .ok()
                .map(|_| ip)
            };
            let (p0, p1, p2, p3) = tokio::join!(
                check_ip(gateway_ips.first().copied()),
                check_ip(gateway_ips.get(1).copied()),
                check_ip(gateway_ips.get(2).copied()),
                check_ip(gateway_ips.get(3).copied()),
            );
            let mut reachable_gws: Vec<IpAddr> = [p0, p1, p2, p3].into_iter().flatten().collect();

            // Second wave: remaining static direct gateway subnets + carrier-independent IPv6 gateway.
            if reachable_gws.is_empty() {
                let mut wave2: Vec<IpAddr> = gateway_ips.iter().skip(4).copied().take(3).collect();
                if dst_ip.is_ipv4() {
                    if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
                        if !wave2.contains(&v6_gw) {
                            wave2.push(v6_gw);
                        }
                    }
                }
                if !wave2.is_empty() {
                    let (w0, w1, w2, w3) = tokio::join!(
                        check_ip(wave2.first().copied()),
                        check_ip(wave2.get(1).copied()),
                        check_ip(wave2.get(2).copied()),
                        check_ip(wave2.get(3).copied()),
                    );
                    reachable_gws.extend([w0, w1, w2, w3].into_iter().flatten());
                }
            }

            // Protected DoH edge-IP fallback ONLY if all static direct gateway IPs were unreachable.
            if reachable_gws.is_empty() {
                let doh_ips = resolve_ws_fallback_doh_ips(&domains, &ws_tls, protector).await;
                let extra: Vec<IpAddr> = doh_ips
                    .into_iter()
                    .filter(|ip| !gateway_ips.contains(ip))
                    .take(2)
                    .collect();
                if !extra.is_empty() {
                    let (d0, d1) = tokio::join!(
                        check_ip(extra.first().copied()),
                        check_ip(extra.get(1).copied()),
                    );
                    reachable_gws.extend([d0, d1].into_iter().flatten());
                }
            }

            if reachable_gws.is_empty() {
                direct_tcp_blocked = true;
            } else {
                for gw_ip in reachable_gws {
                    let pref_strat = direct_pref.and_then(|(pip, ps)| (pip == gw_ip).then_some(ps));
                    let target = SocketAddr::new(gw_ip, 443);
                    for domain in &domains {
                        match Self::connect_single_host(
                            TelegramSingleHostReq {
                                target,
                                domain,
                                compat,
                                tls_profile: &ws_tls,
                                timeout,
                                use_desync,
                                preferred_strategy: pref_strat,
                            },
                            protector,
                        )
                        .await
                        {
                            Ok((tls, WsUpgradeOutcome::Upgraded(leftover), used_strat)) => {
                                return Ok((
                                    Self {
                                        transport: WsTransportStream::Tls(Box::new(tls)),
                                        read_buf: leftover,
                                        frag_buf: Vec::new(),
                                        expecting_cont: false,
                                    },
                                    WsRouteWinner::Direct {
                                        gw_ip,
                                        strategy: used_strat,
                                    },
                                    false,
                                ));
                            }
                            Ok((_, WsUpgradeOutcome::RedirectHost(redir_host), used_strat)) => {
                                match Self::connect_single_host(
                                    TelegramSingleHostReq {
                                        target,
                                        domain: &redir_host,
                                        compat,
                                        tls_profile: &ws_tls,
                                        timeout,
                                        use_desync,
                                        preferred_strategy: Some(used_strat),
                                    },
                                    protector,
                                )
                                .await
                                {
                                    Ok((
                                        tls2,
                                        WsUpgradeOutcome::Upgraded(leftover),
                                        used_strat2,
                                    )) => {
                                        return Ok((
                                            Self {
                                                transport: WsTransportStream::Tls(Box::new(tls2)),
                                                read_buf: leftover,
                                                frag_buf: Vec::new(),
                                                expecting_cont: false,
                                            },
                                            WsRouteWinner::Direct {
                                                gw_ip,
                                                strategy: used_strat2,
                                            },
                                            false,
                                        ));
                                    }
                                    Ok((_, WsUpgradeOutcome::RedirectHost(_), _)) => {
                                        last_err = TransportError::Protocol(
                                            "Too many Telegram WS redirects".to_string(),
                                        );
                                    }
                                    Err(e) => last_err = e,
                                }
                            }
                            Err(e @ TransportError::Io(_))
                            | Err(e @ TransportError::Timeout(_)) => {
                                last_err = e;
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                }
            }
        }

        // 2. Personal Cloudflare Worker / WS relay fallback when configured (unless already tried in step 0).
        if !tried_custom_relay {
            if let Some(relay) = compat
                .telegram_ws_relay_url
                .as_deref()
                .and_then(parse_telegram_ws_relay_url)
            {
                let relay_pref = match &preferred {
                    Some(WsRouteWinner::CustomRelay { relay_ip, strategy }) => {
                        Some((*relay_ip, *strategy))
                    }
                    _ => None,
                };
                match Self::connect_relay_endpoint(
                    TelegramRelayEndpointReq {
                        relay: &relay,
                        target_domain: &domains[0],
                        compat,
                        tls_profile: &ws_tls,
                        timeout,
                        use_desync,
                        preferred: relay_pref,
                    },
                    protector,
                )
                .await
                {
                    Ok((ws, relay_ip, used_strat)) => {
                        return Ok((
                            ws,
                            WsRouteWinner::CustomRelay {
                                relay_ip,
                                strategy: used_strat,
                            },
                            direct_tcp_blocked,
                        ));
                    }
                    Err(err @ TransportError::TlsCert(_)) => return Err(err),
                    Err(e) => last_err = e,
                }
            }
        }

        // 3. Built-in / user-managed Cloudflare Proxy pool (WS/80 fast-path + Split-SNI WSS/443).
        if compat.telegram_cf_proxy_enabled {
            match Self::connect_cf_proxy_pool(
                dc_id, compat, &ws_tls, timeout, protector, use_desync,
            )
            .await
            {
                Ok((ws, winner)) => return Ok((ws, winner, direct_tcp_blocked)),
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => last_err = e,
            }
        }

        Err(last_err)
    }

    pub(super) async fn connect_relay_endpoint(
        req: TelegramRelayEndpointReq<'_>,
        protector: &dyn SocketProtector,
    ) -> Result<(Self, IpAddr, Option<DesyncStrategy>), TransportError> {
        let TelegramRelayEndpointReq {
            relay,
            target_domain,
            compat,
            tls_profile,
            timeout,
            use_desync,
            preferred,
        } = req;
        let mut relay_ips = Vec::with_capacity(8);
        if let Some((pref_ip, _)) = preferred {
            if !bootfi_model::is_private_or_lan_ip(pref_ip)
                || crate::wss_relay::allow_test_loopback(pref_ip)
            {
                relay_ips.push(pref_ip);
            }
        }
        if let Ok(ip) = relay.host.parse::<IpAddr>() {
            if (!bootfi_model::is_private_or_lan_ip(ip)
                || crate::wss_relay::allow_test_loopback(ip))
                && !relay_ips.contains(&ip)
            {
                relay_ips.push(ip);
            }
        } else {
            let doh = resolve_ws_fallback_doh_ips(
                std::slice::from_ref(&relay.host),
                tls_profile,
                protector,
            )
            .await;
            for ip in doh {
                if !relay_ips.contains(&ip) {
                    relay_ips.push(ip);
                }
            }
            for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
                if !relay_ips.contains(&edge_ip) {
                    relay_ips.push(edge_ip);
                }
            }
        }
        if relay_ips.is_empty() {
            return Err(TransportError::Protocol(format!(
                "Telegram WS relay host {} could not be resolved",
                relay.host
            )));
        }

        let mut ws_tls = tls_profile.clone();
        ws_tls.alpn_http11 = true;

        let request_path = build_ws_relay_request_path(&relay.base_path, target_domain);
        let per_try = timeout
            .max(Duration::from_millis(2200))
            .min(Duration::from_millis(2800));
        let overall_deadline = tokio::time::Instant::now()
            + timeout.clamp(Duration::from_secs(8), Duration::from_secs(18));
        let mut last_err = TransportError::Protocol("Telegram WS relay failed".to_string());

        for ip in relay_ips.into_iter().take(6) {
            if tokio::time::Instant::now() >= overall_deadline {
                break;
            }
            let pref_strat = preferred.and_then(|(pip, ps)| (pip == ip).then_some(ps));
            let candidates = ws_desync_candidates(compat, pref_strat, use_desync);
            let target = SocketAddr::new(ip, relay.port);

            for strat_opt in candidates.into_iter().take(10) {
                let rem = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let try_timeout = per_try.min(rem);
                let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
                let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
                let tcp = match connect_tcp_protected_with_opts(
                    target,
                    try_timeout,
                    protector,
                    true,
                    mss,
                    win_clamp,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = e;
                        break;
                    }
                };
                let mut relay_compat = compat.clone();
                if !relay.use_tls {
                    relay_compat.http_host_mix = true;
                }
                let maybe = match strat_opt {
                    Some(strat) => MaybeDesyncStream::Desync(Box::new(
                        DesyncFirstWriteStream::with_strategy(tcp, relay_compat, strat),
                    )),
                    None => MaybeDesyncStream::Plain(tcp),
                };

                let mut transport = if relay.use_tls {
                    match connect_tls_stream(maybe, &relay.host, &ws_tls, try_timeout).await {
                        Ok(t) => WsTransportStream::Tls(Box::new(t)),
                        Err(err @ TransportError::TlsCert(_)) => return Err(err),
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                } else {
                    WsTransportStream::Plain(maybe)
                };

                let host_header = if (relay.use_tls && relay.port != 443)
                    || (!relay.use_tls && relay.port != 80)
                {
                    format!("{}:{}", relay.host, relay.port)
                } else {
                    relay.host.clone()
                };
                match send_ws_upgrade_handshake_with_path(
                    &mut transport,
                    &host_header,
                    &request_path,
                    Some(target_domain),
                    try_timeout,
                )
                .await
                {
                    Ok(WsUpgradeOutcome::Upgraded(leftover)) => {
                        return Ok((
                            Self {
                                transport,
                                read_buf: leftover,
                                frag_buf: Vec::new(),
                                expecting_cont: false,
                            },
                            ip,
                            strat_opt,
                        ));
                    }
                    Ok(WsUpgradeOutcome::RedirectHost(h)) => {
                        last_err = TransportError::Protocol(format!("Relay redirected to {h}"));
                    }
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    }
}
