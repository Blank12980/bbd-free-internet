use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, is_cloudflare_ip, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh_with_desync_fallback};
use crate::error::TransportError;
use crate::local_compat::{resolve_strategy, DesyncFirstWriteStream, DesyncStrategy};
use crate::socket::{connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, TcpDesyncMode, WssRelayConfig};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use super::stream::*;
use super::url_frame::*;

pub async fn resolve_public_host_protected(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<SocketAddr>, TransportError> {
    resolve_relay_addrs_with_policy(host, port, allow_ipv6, timeout, protector, false).await
}

pub(crate) async fn resolve_relay_addrs(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<SocketAddr>, TransportError> {
    resolve_relay_addrs_with_policy(host, port, allow_ipv6, timeout, protector, false).await
}

/// Resolves a relay/node host using protected DoH with desync fallback and SSRF filtering.
/// Plain OS DNS (`lookup_host`) is only consulted when `allow_os_fallback == true`.
pub async fn resolve_relay_addrs_with_policy(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
    allow_os_fallback: bool,
) -> Result<Vec<SocketAddr>, TransportError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !allow_test_loopback(ip) {
            return Err(TransportError::InvalidConfig(format!(
                "refusing private/LAN relay IP {ip}"
            )));
        }
        if !allow_ipv6 && ip.is_ipv6() {
            return Err(TransportError::InvalidConfig(format!(
                "IPv6 disabled for relay IP {ip}"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut out = Vec::with_capacity(4);
    let tls = TlsClientProfile::default();
    const CLEAN_DOH: [([u8; 4], &str); 4] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
        ([8, 8, 8, 8], "dns.google"),
        ([94, 140, 14, 140], "unfiltered.adguard-dns.com"),
    ];
    let qtypes: &[u16] = if allow_ipv6 { &[1, 28] } else { &[1] };
    for (octets, doh_host) in CLEAN_DOH {
        let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
        for &qtype in qtypes {
            let tx_id: u16 = rand::random();
            if let Ok(q) = build_dns_query(tx_id, host, qtype) {
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    sa,
                    doh_host,
                    "/dns-query",
                    &q,
                    &tls,
                    timeout.min(Duration::from_millis(1300)),
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && (allow_ipv6 || ip.is_ipv4()) {
                                let cand = SocketAddr::new(ip, port);
                                if !out.contains(&cand) {
                                    out.push(cand);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }

    if out.is_empty() && allow_os_fallback {
        let sys = tokio::time::timeout(
            timeout.min(Duration::from_millis(2000)),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| TransportError::Timeout(format!("DNS lookup timed out for {host}")))??;
        for sa in sys {
            if !is_private_or_lan_ip(sa.ip()) && (allow_ipv6 || sa.is_ipv4()) && !out.contains(&sa)
            {
                out.push(sa);
            }
        }
    }

    if out.is_empty() {
        return Err(TransportError::InvalidConfig(format!(
            "No reachable IP resolved for WSS relay {host}"
        )));
    }
    Ok(out)
}

/// Metadata describing which Layer 1 (clean-edge) and Layer 2 (outer DPI desync) steps
/// unlocked the WSS relay tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConnectMeta {
    pub connected_addr: SocketAddr,
    pub used_edge_override: bool,
    pub used_cf_clean_edge: bool,
    pub used_outer_desync: Option<DesyncStrategy>,
}

pub(crate) const OUTER_RELAY_DESYNC_CASCADE: [DesyncStrategy; 6] = [
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::EarlyName,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
];

/// Resolves candidate socket addresses for an external relay, applying a validated non-private
/// `edge_override` first and tracking whether the origin sits on Cloudflare AS13335.
pub(crate) async fn resolve_relay_candidates(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    edge_override: Option<SocketAddr>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(Vec<(SocketAddr, bool, bool)>, bool, Option<IpAddr>), TransportError> {
    let mut addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(6);
    if let Some(ov) = edge_override {
        if !is_private_or_lan_ip(ov.ip()) && (allow_ipv6 || ov.ip().is_ipv4()) {
            addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
        }
    }
    let resolved_res = resolve_relay_addrs(host, port, allow_ipv6, timeout, protector).await;
    let mut saw_cf_origin = addrs.iter().any(|(_, _, is_cf)| *is_cf);
    let mut blocked_cf_ip: Option<IpAddr> = None;
    match resolved_res {
        Ok(resolved) => {
            for sa in resolved {
                if is_cloudflare_ip(sa.ip()) {
                    saw_cf_origin = true;
                    blocked_cf_ip.get_or_insert(sa.ip());
                }
                if addrs.iter().all(|(existing, _, _)| *existing != sa) {
                    addrs.push((sa, false, false));
                }
            }
        }
        Err(e) if addrs.is_empty() => return Err(e),
        Err(_) => {}
    }
    Ok((addrs, saw_cf_origin, blocked_cf_ip))
}

/// Input bundle for `dial_relay_stream`.
pub(crate) struct DialRelayStreamReq<'a> {
    pub(crate) addr: SocketAddr,
    pub(crate) use_tls: bool,
    pub(crate) sni: &'a str,
    pub(crate) tls_profile: &'a TlsClientProfile,
    pub(crate) compat: &'a LocalCompatProfile,
    pub(crate) desync_mode: TcpDesyncMode,
    pub(crate) outer_desync_override: Option<DesyncStrategy>,
    pub(crate) allow_outer_desync_cascade: bool,
    pub(crate) timeout: Duration,
}

/// Dials a relay TCP or TLS stream with optional Layer 2 outer DPI desync override or cascade.
pub(crate) async fn dial_relay_stream(
    req: DialRelayStreamReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<(BoxedAsyncStream, Option<DesyncStrategy>), TransportError> {
    let DialRelayStreamReq {
        addr,
        use_tls,
        sni,
        tls_profile,
        compat,
        desync_mode,
        outer_desync_override,
        allow_outer_desync_cascade,
        timeout,
    } = req;
    if !use_tls {
        let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
        return Ok((Box::new(tcp), None));
    }

    let explicit_strat = outer_desync_override.or_else(|| {
        (desync_mode != TcpDesyncMode::Auto).then(|| resolve_strategy(desync_mode, None))
    });
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    match explicit_strat {
        Some(strat) => {
            let desync = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
            let tls = connect_tls_stream(desync, sni, tls_profile, timeout).await?;
            Ok((Box::new(tls), Some(strat)))
        }
        None => match connect_tls_stream(tcp, sni, tls_profile, timeout).await {
            Ok(tls) => Ok((Box::new(tls), None)),
            Err(e @ TransportError::TlsCert(_)) => Err(e),
            Err(first_err) => {
                let mut last_err = first_err;
                let cascade: &[DesyncStrategy] = if allow_outer_desync_cascade {
                    &OUTER_RELAY_DESYNC_CASCADE
                } else {
                    &OUTER_RELAY_DESYNC_CASCADE[..1]
                };
                for &strat in cascade {
                    let Ok(tcp2) = connect_tcp_protected(addr, timeout, protector, true).await
                    else {
                        break;
                    };
                    let desync = DesyncFirstWriteStream::with_strategy(tcp2, compat.clone(), strat);
                    match connect_tls_stream(desync, sni, tls_profile, timeout).await {
                        Ok(tls) => return Ok((Box::new(tls), Some(strat))),
                        Err(e @ TransportError::TlsCert(_)) => return Err(e),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        },
    }
}

/// Input bundle for `connect_wss_tcp_relay_with_options`.
pub struct WssRelayConnectReq<'a> {
    pub cfg: &'a WssRelayConfig,
    pub target_host: &'a str,
    pub target_port: u16,
    pub auth_token: Option<&'a str>,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub edge_override: Option<SocketAddr>,
    pub outer_desync_override: Option<DesyncStrategy>,
    pub allow_cf_edge_discovery: bool,
    pub allow_outer_desync_cascade: bool,
    pub timeout: Duration,
}

/// Connects to a serverless WSS-to-TCP relay with optional Layer 1 clean-edge IP/port override,
/// Layer 2 outer DPI desync override or bounded fallback cascade, and backup URL failover.
pub async fn connect_wss_tcp_relay_with_options(
    req: WssRelayConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let cfg = req.cfg;
    if cfg.backup_urls.is_empty() {
        return connect_wss_tcp_relay_single(req, protector).await;
    }
    let rotator = crate::xhttp::RelayUrlRotator::new(&cfg.url, &cfg.backup_urls);
    let total = 1 + cfg.backup_urls.len().min(7);
    let mut last_err = TransportError::Protocol("WSS relay unavailable".to_string());
    let mut seen = Vec::with_capacity(total);
    for idx in 0..total {
        let Some(url) = (if idx == 0 {
            rotator.current()
        } else {
            rotator.advance()
        }) else {
            break;
        };
        if seen.contains(&url) {
            continue;
        }
        seen.push(url.clone());
        let mut attempt_cfg = cfg.clone();
        attempt_cfg.url = url;
        match connect_wss_tcp_relay_single(
            WssRelayConnectReq {
                cfg: &attempt_cfg,
                edge_override: if idx == 0 { req.edge_override } else { None },
                ..req
            },
            protector,
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(e @ (TransportError::Auth(_) | TransportError::TlsCert(_))) => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub(super) async fn connect_wss_tcp_relay_single(
    req: WssRelayConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let WssRelayConnectReq {
        cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
    } = req;
    let parsed = parse_wss_relay_url(&cfg.url)?;
    let mut addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(6);
    if let Some(ov) = edge_override {
        if !is_private_or_lan_ip(ov.ip()) && (cfg.allow_ipv6 || ov.ip().is_ipv4()) {
            addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
        }
    }
    let resolved_res = resolve_relay_addrs(
        &parsed.host,
        parsed.port,
        cfg.allow_ipv6,
        timeout,
        protector,
    )
    .await;
    let mut saw_cf_origin = addrs.iter().any(|(_, _, is_cf)| *is_cf);
    let mut blocked_cf_ip: Option<IpAddr> = None;
    match resolved_res {
        Ok(resolved) => {
            for sa in resolved {
                if is_cloudflare_ip(sa.ip()) {
                    saw_cf_origin = true;
                    blocked_cf_ip.get_or_insert(sa.ip());
                }
                if addrs.iter().all(|(existing, _, _)| *existing != sa) {
                    addrs.push((sa, false, false));
                }
            }
        }
        Err(e) if addrs.is_empty() => return Err(e),
        Err(_) => {}
    }

    let sni = cfg
        .sni_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&parsed.host);
    let host_header =
        if (parsed.use_tls && parsed.port == 443) || (!parsed.use_tls && parsed.port == 80) {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
    let req_path = build_wss_tunnel_request_path_with_query(
        &parsed.base_path,
        parsed.base_query.as_deref(),
        target_host,
        target_port,
    );

    let mut ws_tls_profile = tls_profile.clone();
    ws_tls_profile.alpn_http11 = true;

    let mut last_err = TransportError::Protocol("WSS relay unreachable".to_string());
    let mut tcp_succeeded_once = false;
    let mut idx = 0usize;
    let mut cf_discovery_done = false;
    while idx < addrs.len() && idx < 6 {
        let (addr, is_edge_override, is_cf_discovered) = addrs[idx];
        idx += 1;

        if !parsed.use_tls {
            match connect_tcp_protected(addr, timeout, protector, true).await {
                Ok(tcp) => {
                    tcp_succeeded_once = true;
                    let boxed: BoxedAsyncStream = Box::new(tcp);
                    match perform_ws_tunnel_handshake(
                        boxed,
                        &host_header,
                        &req_path,
                        auth_token,
                        timeout,
                    )
                    .await
                    {
                        Ok(ws) => {
                            return Ok((
                                ws,
                                RelayConnectMeta {
                                    connected_addr: addr,
                                    used_edge_override: is_edge_override || is_cf_discovered,
                                    used_cf_clean_edge: is_cf_discovered,
                                    used_outer_desync: None,
                                },
                            ));
                        }
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                }
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        }

        let explicit_strat = outer_desync_override.or_else(|| {
            (cfg.desync_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(cfg.desync_mode, None))
        });

        let tcp: TcpStream = match connect_tcp_protected(addr, timeout, protector, true).await {
            Ok(s) => {
                tcp_succeeded_once = true;
                s
            }
            Err(e) => {
                last_err = e;
                // Trigger Layer 1 Cloudflare clean-edge + alt port discovery if all resolved IPs fail TCP.
                if idx == addrs.len()
                    && !tcp_succeeded_once
                    && allow_cf_edge_discovery
                    && saw_cf_origin
                    && !cf_discovery_done
                {
                    cf_discovery_done = true;
                    let discovered = discover_reachable_cloudflare_edge_with_ref(
                        blocked_cf_ip,
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        timeout.min(Duration::from_millis(1200)),
                        protector,
                    )
                    .await;
                    for edge in discovered.into_iter().take(3) {
                        if addrs.iter().all(|(existing, _, _)| *existing != edge) {
                            addrs.push((edge, true, true));
                        }
                    }
                }
                continue;
            }
        };

        let mut used_desync: Option<DesyncStrategy> = None;
        let first_stream: BoxedAsyncStream = match explicit_strat {
            Some(strat) => {
                let desync = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
                match connect_tls_stream(desync, sni, &ws_tls_profile, timeout).await {
                    Ok(tls) => {
                        used_desync = Some(strat);
                        Box::new(tls)
                    }
                    Err(e @ TransportError::TlsCert(_)) => return Err(e),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            None => match connect_tls_stream(tcp, sni, &ws_tls_profile, timeout).await {
                Ok(tls) => Box::new(tls),
                Err(e @ TransportError::TlsCert(_)) => return Err(e),
                Err(first_err) => {
                    last_err = first_err;
                    let cascade: &[DesyncStrategy] = if allow_outer_desync_cascade {
                        &OUTER_RELAY_DESYNC_CASCADE
                    } else {
                        &OUTER_RELAY_DESYNC_CASCADE[..1]
                    };
                    let mut unlocked_tls: Option<BoxedAsyncStream> = None;
                    for &strat in cascade {
                        let Ok(tcp2) = connect_tcp_protected(addr, timeout, protector, true).await
                        else {
                            break;
                        };
                        let desync =
                            DesyncFirstWriteStream::with_strategy(tcp2, compat.clone(), strat);
                        match connect_tls_stream(desync, sni, &ws_tls_profile, timeout).await {
                            Ok(tls) => {
                                used_desync = Some(strat);
                                unlocked_tls = Some(Box::new(tls));
                                break;
                            }
                            Err(e @ TransportError::TlsCert(_)) => return Err(e),
                            Err(e) => last_err = e,
                        }
                    }
                    match unlocked_tls {
                        Some(s) => s,
                        None => continue,
                    }
                }
            },
        };

        match perform_ws_tunnel_handshake(
            first_stream,
            &host_header,
            &req_path,
            auth_token,
            timeout,
        )
        .await
        {
            Ok(ws) => {
                return Ok((
                    ws,
                    RelayConnectMeta {
                        connected_addr: addr,
                        used_edge_override: is_edge_override || is_cf_discovered,
                        used_cf_clean_edge: is_cf_discovered,
                        used_outer_desync: used_desync,
                    },
                ));
            }
            Err(e @ TransportError::Auth(_)) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

/// Connects to a serverless WSS-to-TCP relay (Google Cloud Run / Cloudflare Worker),
/// automatically trying DPI desync if the relay domain's TLS handshake is interfered with.
pub async fn connect_wss_tcp_relay(
    req: WssRelayConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<WssTcpTunnelStream<BoxedAsyncStream>, TransportError> {
    connect_wss_tcp_relay_with_options(
        WssRelayConnectReq {
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            ..req
        },
        protector,
    )
    .await
    .map(|(ws, _)| ws)
}

/// Probes a `WssRelayConfig` by opening a tunnel to `example.com:443` and verifying TLS inside.
pub async fn probe_wss_relay(
    cfg: &WssRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let compat = LocalCompatProfile::default();
    let stream = connect_wss_tcp_relay(
        WssRelayConnectReq {
            cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token,
            tls_profile,
            compat: &compat,
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout,
        },
        protector,
    )
    .await?;
    let mut inner_tls_profile = tls_profile.clone();
    inner_tls_profile.alpn_http11 = true;
    let _inner_tls = connect_tls_stream(stream, "example.com", &inner_tls_profile, timeout).await?;
    Ok(started.elapsed().as_millis() as u32)
}
