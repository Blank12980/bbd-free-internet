use super::mtproto::verify_mtproto_over_ws;
use super::stream::TelegramWsStream;
use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
    CLOUDFLARE_ALT_HTTP_PORTS, CLOUDFLARE_EDGE_POOL,
};
use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh_with_desync_fallback};
use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::cf_pool::*;
use super::gateway_cache::*;

/// Result of a live Cloudflare Proxy reachability probe (`WS/80` alt ports or split-SNI `WSS/443`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfProxyProbeHit {
    pub domain: String,
    pub host: String,
    pub edge_ip: IpAddr,
    pub port: u16,
    pub use_tls: bool,
    pub strategy: Option<DesyncStrategy>,
    pub rtt_ms: u32,
}

pub(super) async fn resolve_cf_proxy_edges(
    base_domain: &str,
    host_header: &str,
    is_manual: bool,
    edge_offset: usize,
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(8);
    if is_manual {
        let doh = resolve_ws_fallback_doh_ips(
            &[host_header.to_string(), base_domain.to_string()],
            tls_profile,
            protector,
        )
        .await;
        for ip in doh {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let total = CLOUDFLARE_EDGE_POOL.len();
    for step in 0..4 {
        let edge = CLOUDFLARE_EDGE_POOL[(edge_offset * 3 + step) % total];
        if !ips.contains(&edge) {
            ips.push(edge);
        }
    }
    for &edge in &CLOUDFLARE_ANYCAST_EDGE_IPS {
        if !ips.contains(&edge) {
            ips.push(edge);
        }
    }
    ips
}

pub(super) async fn map_cf_edge_targets(
    targets: &[(String, String, IpAddr)],
    ports: &[u16],
    default_port: u16,
    protector: &dyn SocketProtector,
) -> Vec<(String, String, IpAddr, u16)> {
    let clean = discover_reachable_cloudflare_edge_with_ref(
        None,
        ports,
        Duration::from_millis(850),
        protector,
    )
    .await;
    if clean.is_empty() {
        targets
            .iter()
            .map(|(d, h, ip)| (d.clone(), h.clone(), *ip, default_port))
            .collect()
    } else {
        targets
            .iter()
            .enumerate()
            .map(|(i, (d, h, ip))| {
                // Preserve non-Cloudflare (e.g., manual dedicated) resolved IPs instead of replacing with CF edge pool.
                if !crate::cloudflare_edge::is_cloudflare_ip(*ip) {
                    (d.clone(), h.clone(), *ip, default_port)
                } else {
                    let edge = clean[i % clean.len()];
                    (d.clone(), h.clone(), edge.ip(), edge.port())
                }
            })
            .collect()
    }
}

/// Probes available Cloudflare Proxy domains (`WS/80` alt ports first when enabled, followed by
/// HTTP-split `WS/80` and split-SNI `WSS/443`), verifying BOTH WebSocket 101 AND MTProto `resPQ`
/// round-trip before declaring success.
pub async fn probe_cf_proxy_for_dc(
    dc_id: u8,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<CfProxyProbeHit> {
    probe_cf_proxy_for_dc_filtered(dc_id, compat, tls_profile, timeout, protector, false).await
}

/// Filtered variant of `probe_cf_proxy_for_dc` allowing callers (e.g. negative-feedback AutoTune)
/// to skip `WS/80` when `cf_ws80` failed at runtime and force verified `WSS/443`.
pub async fn probe_cf_proxy_for_dc_filtered(
    dc_id: u8,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
    skip_ws80: bool,
) -> Option<CfProxyProbeHit> {
    if !compat.telegram_cf_proxy_enabled {
        return None;
    }
    let pool = global_cf_proxy_pool();
    let candidates = pool.select_candidates(dc_id, &compat.telegram_cf_proxy_domains);
    if candidates.is_empty() {
        return None;
    }

    let per_try = timeout
        .max(Duration::from_millis(1600))
        .min(Duration::from_millis(2400));

    let mut targets: Vec<(String, String, IpAddr)> = Vec::with_capacity(3);
    for (idx, (domain, is_manual)) in candidates.into_iter().take(3).enumerate() {
        let host = cf_proxy_host(dc_id, &domain);
        let edges =
            resolve_cf_proxy_edges(&domain, &host, is_manual, idx, tls_profile, protector).await;
        if let Some(&edge_ip) = edges.first() {
            targets.push((domain, host, edge_ip));
        }
    }
    if targets.is_empty() {
        return None;
    }

    // Phase 1: Clean-edge discovery across official HTTP proxy ports (80, 8080, 8880, 2052, 2082, 2086, 2095),
    // verifying both WebSocket 101 Upgrade AND MTProto resPQ round-trip.
    if compat.telegram_cf_proxy_ws80 && !skip_ws80 {
        let http_targets =
            map_cf_edge_targets(&targets, &CLOUDFLARE_ALT_HTTP_PORTS, 80, protector).await;

        for strat in [None, Some(DesyncStrategy::RawSplitSni)] {
            let probe_one = |target: Option<(String, String, IpAddr, u16)>| async move {
                let (domain, host, edge_ip, port) = target?;
                let started = Instant::now();
                let res = match TelegramWsStream::connect_cf_proxy_single(
                    super::stream_cf::CfProxySingleArgs {
                        edge_ip,
                        port,
                        base_domain: &domain,
                        host_header: &host,
                        use_tls: false,
                        strat_opt: strat,
                        compat,
                        tls_profile,
                        timeout: per_try,
                        protector,
                    },
                )
                .await
                {
                    Ok(mut ws) => verify_mtproto_over_ws(&mut ws, dc_id, per_try).await,
                    Err(e) => Err(e),
                };
                Some((
                    domain,
                    host,
                    edge_ip,
                    port,
                    res,
                    started.elapsed().as_millis() as u32,
                ))
            };

            let (r0, r1, r2) = tokio::join!(
                probe_one(http_targets.first().cloned()),
                probe_one(http_targets.get(1).cloned()),
                probe_one(http_targets.get(2).cloned()),
            );
            if let Some(hit) = [r0, r1, r2].into_iter().flatten().find_map(
                |(domain, host, edge_ip, port, res, rtt_ms)| {
                    res.ok().map(|_| CfProxyProbeHit {
                        domain,
                        host,
                        edge_ip,
                        port,
                        use_tls: false,
                        strategy: strat,
                        rtt_ms,
                    })
                },
            ) {
                pool.record_success(dc_id, &hit.domain, hit.rtt_ms);
                return Some(hit);
            }
        }
    }

    // Phase 2: Split-SNI WSS across clean edges and official HTTPS proxy ports (443, 8443, 2053, 2083, 2087, 2096).
    let https_slice = &targets[..targets.len().min(2)];
    let https_targets =
        map_cf_edge_targets(https_slice, &CLOUDFLARE_ALT_HTTPS_PORTS, 443, protector).await;

    for (domain, host, edge_ip, port) in &https_targets {
        for strat_opt in [
            None,
            Some(DesyncStrategy::Split1OobSni),
            Some(DesyncStrategy::RawOobSni),
            Some(DesyncStrategy::RawSplitSni),
        ] {
            let started = Instant::now();
            match TelegramWsStream::connect_cf_proxy_single(super::stream_cf::CfProxySingleArgs {
                edge_ip: *edge_ip,
                port: *port,
                base_domain: domain,
                host_header: host,
                use_tls: true,
                strat_opt,
                compat,
                tls_profile,
                timeout: per_try,
                protector,
            })
            .await
            {
                Ok(mut ws) => {
                    if verify_mtproto_over_ws(&mut ws, dc_id, per_try)
                        .await
                        .is_ok()
                    {
                        let rtt_ms = started.elapsed().as_millis() as u32;
                        pool.record_success(dc_id, domain, rtt_ms);
                        return Some(CfProxyProbeHit {
                            domain: domain.clone(),
                            host: host.clone(),
                            edge_ip: *edge_ip,
                            port: *port,
                            use_tls: true,
                            strategy: strat_opt,
                            rtt_ms,
                        });
                    }
                    pool.record_failure(dc_id, domain, CfFailureKind::WebSocket);
                }
                Err(err) => {
                    if matches!(err, TransportError::TlsCert(_)) {
                        pool.record_failure(dc_id, domain, CfFailureKind::Tls);
                        break;
                    }
                }
            }
        }
    }

    for (domain, _, _) in targets {
        pool.record_failure(dc_id, &domain, CfFailureKind::Timeout);
    }
    None
}

/// Returns alternate Cloudflare Anycast edge IPs when a relay host runs behind Cloudflare Workers/Pages/CDN,
/// letting the relay leverage working Cloudflare paths (e.g., `162.159.x.x` via BootFI desync) even if
/// the default DNS-returned Cloudflare edge IP is throttled or filtered by the mobile operator.
pub fn cloudflare_relay_edge_fallbacks(host: &str, resolved_ips: &[IpAddr]) -> Vec<IpAddr> {
    let lower = host.trim().to_ascii_lowercase();
    let is_cf_host = lower.ends_with(".workers.dev")
        || lower.ends_with(".pages.dev")
        || resolved_ips.iter().copied().any(is_cloudflare_anycast_ip);
    if !is_cf_host {
        return Vec::new();
    }
    let mut out =
        Vec::with_capacity(CLOUDFLARE_ANYCAST_EDGE_IPS.len() + CLOUDFLARE_EDGE_POOL.len());
    for &ip in CLOUDFLARE_ANYCAST_EDGE_IPS
        .iter()
        .chain(CLOUDFLARE_EDGE_POOL.iter())
    {
        if !resolved_ips.contains(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Builds ordered same-DC MTProto fallback endpoints `(ip, port)` when direct IPv4/443 SYNs drop:
/// 1) same IP on alt ports `5222`, `80`;
/// 2) official DC IPv6 relay (`443`, `5222`, `80`) for IPv6-capable mobile carriers;
/// 3) up to 2 alternate official IPv4 endpoints in the same DC (`443`, `5222`, `80`).
pub fn telegram_dc_mtproto_fallback_addrs(dc_id: u8, primary_dst: SocketAddr) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(12);
    if primary_dst.port() == 443 {
        for alt_port in [5222u16, 80u16] {
            let sa = SocketAddr::new(primary_dst.ip(), alt_port);
            if sa != primary_dst && !out.contains(&sa) {
                out.push(sa);
            }
        }
    }
    if primary_dst.is_ipv4() {
        if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
            for p in [443u16, 5222u16, 80u16] {
                let sa = SocketAddr::new(v6_gw, p);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
    }
    let alt_v4s: &[[u8; 4]] = match dc_id {
        1 => &[[149, 154, 175, 50], [149, 154, 175, 53]],
        2 => &[
            [149, 154, 167, 50],
            [149, 154, 167, 51],
            [149, 154, 167, 41],
        ],
        3 => &[[149, 154, 175, 100], [149, 154, 175, 101]],
        4 => &[[149, 154, 167, 91], [149, 154, 167, 92]],
        5 => &[[91, 108, 56, 100], [91, 108, 56, 101]],
        _ => &[],
    };
    let mut added_v4 = 0usize;
    for oct in alt_v4s {
        let ip = IpAddr::V4(Ipv4Addr::from(*oct));
        if ip == primary_dst.ip() {
            continue;
        }
        added_v4 += 1;
        for p in [443u16, 5222u16, 80u16] {
            let sa = SocketAddr::new(ip, p);
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        if added_v4 >= 2 {
            break;
        }
    }
    out
}

pub(super) async fn resolve_ws_fallback_doh_ips(
    domains: &[String],
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Vec<IpAddr> {
    const DOH_RESOLVERS: [([u8; 4], &str); 3] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
        ([8, 8, 8, 8], "dns.google"),
    ];
    let timeout = Duration::from_millis(1200);
    let mut out = Vec::with_capacity(8);
    for domain in domains.iter().take(2) {
        for qtype in [1u16, 28u16] {
            let tx_id: u16 = rand::random();
            let Ok(query) = build_dns_query(tx_id, domain, qtype) else {
                continue;
            };
            for (octets, host) in DOH_RESOLVERS {
                let doh_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    doh_sa,
                    host,
                    "/dns-query",
                    &query,
                    tls_profile,
                    timeout,
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
    }
    out
}
