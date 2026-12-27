//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, NodeServiceCheck, TcpDesyncMode};
use bootfi_transport::{
    build_dns_query, connect_tcp_protected, connect_tcp_protected_with_opts, connect_tls_stream,
    extract_dns_answers, prioritize_distinct_prefix_ips, probe_telegram_ws_e2e_over_stream,
    probe_tls_body_20kb, probe_tls_http_l7, resolve_dns_doh_with_desync_fallback, resolve_strategy,
    strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp, DesyncFirstWriteStream,
    DesyncStrategy, L7ProbeSpec, MaybeDesyncStream, SharedProtector, SocketProtector,
    TlsClientProfile, WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) async fn resolve_probe_addr(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    protector: &dyn SocketProtector,
) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_ipv6() && !allow_ipv6 {
            return Err(format!("IPv6 disabled for {host}"));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = bootfi_transport::wss_relay::resolve_public_host_protected(
        host,
        port,
        allow_ipv6,
        Duration::from_secs(3),
        protector,
    )
    .await
    .map_err(|e| format!("Cannot resolve {host}: {e}"))?;

    let mut v4 = None;
    let mut v6 = None;
    for sa in addrs {
        if sa.is_ipv4() && v4.is_none() {
            v4 = Some(sa);
        } else if sa.is_ipv6() && allow_ipv6 && v6.is_none() {
            v6 = Some(sa);
        }
    }
    v4.or(v6)
        .ok_or_else(|| format!("No IP resolved for {host}"))
}

pub(super) async fn query_doh_endpoints_concurrently(
    host: &str,
    endpoints: &[([u8; 4], &'static str)],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    let mut set = tokio::task::JoinSet::new();
    for &(octets, doh_host) in endpoints {
        let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
        for qtype in [1u16, 28u16] {
            let tx_id: u16 = rand::random();
            let Ok(q) = build_dns_query(tx_id, host, qtype) else {
                continue;
            };
            let tls_c = tls_profile.clone();
            let prot_c = Arc::clone(protector);
            set.spawn(async move {
                let mut ips_out = Vec::with_capacity(4);
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    sa,
                    doh_host,
                    "/dns-query",
                    &q,
                    &tls_c,
                    timeout,
                    prot_c.as_ref(),
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            let family_ok =
                                (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6());
                            if family_ok && !is_private_or_lan_ip(ip) && !ips_out.contains(&ip) {
                                ips_out.push(ip);
                            }
                        }
                    }
                }
                ips_out
            });
        }
    }
    let mut out = Vec::with_capacity(8);
    while let Some(joined) = set.join_next().await {
        if let Ok(ips) = joined {
            for ip in ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

pub(super) async fn resolve_host_ips_protected_doh(
    host: &str,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) {
            return Vec::new();
        }
        return vec![ip];
    }
    const PRIMARY_DOH: [([u8; 4], &str); 4] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
        ([8, 8, 8, 8], "dns.google"),
        ([94, 140, 14, 140], "unfiltered.adguard-dns.com"),
    ];
    const SECONDARY_DOH: [([u8; 4], &str); 4] = [
        ([194, 242, 2, 2], "dns.mullvad.net"),
        ([208, 67, 222, 222], "dns.opendns.com"),
        ([149, 112, 112, 112], "dns.quad9.net"),
        ([94, 140, 15, 15], "unfiltered.adguard-dns.com"),
    ];
    let timeout = Duration::from_millis(1200);
    let mut out =
        query_doh_endpoints_concurrently(host, &PRIMARY_DOH, tls_profile, timeout, protector).await;
    if out.is_empty() {
        out =
            query_doh_endpoints_concurrently(host, &SECONDARY_DOH, tls_profile, timeout, protector)
                .await;
    }
    if out.is_empty() {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(timeout, tokio::net::lookup_host((host, 443))).await
        {
            for sa in addrs {
                let ip = sa.ip();
                if !is_private_or_lan_ip(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    prioritize_distinct_prefix_ips(out, &[], 6)
}

pub(super) async fn resolve_host_protected_doh(
    host: &str,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Option<IpAddr> {
    resolve_host_ips_protected_doh(host, tls_profile, protector)
        .await
        .into_iter()
        .next()
}

pub(super) struct CompatServiceProbeTarget {
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    pub(super) host: String,
    pub(super) compat: LocalCompatProfile,
    pub(super) strategy: Option<DesyncStrategy>,
    pub(super) check_body: bool,
    pub(super) check_ws: bool,
}

pub(super) async fn test_single_compat_service_attempt(
    req: CompatServiceProbeTarget,
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Result<u32, String> {
    let started = Instant::now();
    let timeout = Duration::from_millis(2200);
    let mss = req.strategy.and_then(|s| strategy_tcp_mss(s, &req.compat));
    let win_clamp = req.strategy.and_then(strategy_tcp_window_clamp);
    let tcp = connect_tcp_protected_with_opts(
        SocketAddr::new(req.ip, req.port),
        timeout,
        protector,
        true,
        mss,
        win_clamp,
    )
    .await
    .map_err(|e| e.to_string())?;

    let maybe_stream = match req.strategy {
        Some(strat) => MaybeDesyncStream::Desync(Box::new(DesyncFirstWriteStream::with_strategy(
            tcp, req.compat, strat,
        ))),
        None => MaybeDesyncStream::Plain(tcp),
    };
    let mut tls = connect_tls_stream(maybe_stream, &req.host, tls_profile, timeout)
        .await
        .map_err(|e| e.to_string())?;

    if req.host.eq_ignore_ascii_case("gateway.discord.gg") {
        let l7 = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![101],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
        };
        let out = probe_tls_http_l7(&mut tls, &req.host, &l7, Duration::from_millis(2200)).await;
        if !out.ok {
            return Err(out.detail);
        }
    } else if req.check_body {
        let (ok, kb) = probe_tls_body_20kb(&mut tls, &req.host, Duration::from_millis(2200)).await;
        if !ok {
            return Err(format!("Body stalled at {kb} KB"));
        }
    } else if !req.check_ws && req.host.eq_ignore_ascii_case("mmg.whatsapp.net") {
        let l7 = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200, 301, 302, 400, 401, 403, 404, 405, 410],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
        };
        let out = probe_tls_http_l7(&mut tls, &req.host, &l7, Duration::from_millis(2200)).await;
        if !out.ok {
            return Err(out.detail);
        }
    }
    if req.check_ws {
        let dc_id = if req.host.contains('4') { 4u8 } else { 2u8 };
        probe_telegram_ws_e2e_over_stream(&mut tls, &req.host, "/apiws", None, dc_id, timeout)
            .await
            .map_err(|e| format!("WS+MTProto check failed ({e})"))?;
    }
    Ok(started.elapsed().as_millis() as u32)
}

pub(super) struct CompatWaveTarget<'a> {
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    pub(super) host: &'a str,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) check_body: bool,
}

pub(super) async fn run_compat_strategy_wave(
    target: CompatWaveTarget<'_>,
    wave: &[DesyncStrategy],
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Result<(DesyncStrategy, u32), String> {
    let CompatWaveTarget {
        ip,
        port,
        host,
        compat,
        check_body,
    } = target;
    let mut set = tokio::task::JoinSet::new();
    for &strat in wave {
        let host_c = host.to_string();
        let compat_c = compat.clone();
        let tls_c = tls_profile.clone();
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let res = test_single_compat_service_attempt(
                CompatServiceProbeTarget {
                    ip,
                    port,
                    host: host_c,
                    compat: compat_c,
                    strategy: Some(strat),
                    check_body,
                    check_ws: false,
                },
                &tls_c,
                prot_c.as_ref(),
            )
            .await;
            (strat, res)
        });
    }
    let mut last_err = "TLS blocked".to_string();
    while let Some(joined) = set.join_next().await {
        if let Ok((strat, res)) = joined {
            match res {
                Ok(rtt) => {
                    set.abort_all();
                    return Ok((strat, rtt));
                }
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

pub(super) async fn race_tcp_443(
    ips: &[IpAddr],
    timeout: Duration,
    protector: &SharedProtector,
) -> Option<IpAddr> {
    let candidates: Vec<IpAddr> = ips.iter().copied().take(4).collect();
    if candidates.is_empty() {
        return None;
    }
    let mut set = tokio::task::JoinSet::new();
    for cand_ip in candidates {
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let ok = connect_tcp_protected(
                SocketAddr::new(cand_ip, 443),
                timeout,
                prot_c.as_ref(),
                true,
            )
            .await
            .is_ok();
            (cand_ip, ok)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((cand_ip, true)) = joined {
            set.abort_all();
            return Some(cand_ip);
        }
    }
    None
}

pub(super) struct CompatServiceIpProbe<'a> {
    pub(super) service: &'a str,
    pub(super) host: &'a str,
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    pub(super) check_body: bool,
    pub(super) effective_mode: TcpDesyncMode,
    pub(super) used_gfe_fallback: bool,
    pub(super) used_wa_vip_fallback: bool,
    pub(super) compat: &'a LocalCompatProfile,
}

pub(super) async fn probe_compat_service_on_ip(
    req: CompatServiceIpProbe<'_>,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Result<NodeServiceCheck, String> {
    let CompatServiceIpProbe {
        service,
        host,
        ip,
        port,
        check_body,
        effective_mode,
        used_gfe_fallback,
        used_wa_vip_fallback,
        compat,
    } = req;
    if effective_mode == TcpDesyncMode::Auto {
        if let Ok(rtt) = test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: None,
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some(if used_gfe_fallback {
                    "gfe_fallback".to_string()
                } else if used_wa_vip_fallback {
                    "wa_vip_fallback".to_string()
                } else {
                    "direct".to_string()
                }),
                detail: Some(if used_gfe_fallback {
                    format!("GFE fallback OK ({ip}:{port})")
                } else if used_wa_vip_fallback {
                    format!("WhatsApp VIP fallback OK ({ip}:{port})")
                } else if port != 443 {
                    format!("Alt port OK ({ip}:{port})")
                } else {
                    "Direct TLS OK".to_string()
                }),
            });
        }

        if let Ok((strat, rtt)) = run_compat_strategy_wave(
            CompatWaveTarget {
                ip,
                port,
                host,
                compat,
                check_body,
            },
            &WAVE1_STRATEGIES,
            tls_profile,
            protector,
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some(strategy_name(strat).to_string()),
                detail: Some(format!("Bypassed with {}", strategy_name(strat))),
            });
        }

        run_compat_strategy_wave(
            CompatWaveTarget {
                ip,
                port,
                host,
                compat,
                check_body,
            },
            &WAVE2_STRATEGIES,
            tls_profile,
            protector,
        )
        .await
        .map(|(strat, rtt)| NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: true,
            rtt_ms: Some(rtt),
            strategy: Some(strategy_name(strat).to_string()),
            detail: Some(format!("Bypassed with {}", strategy_name(strat))),
        })
    } else {
        let explicit_strat = resolve_strategy(effective_mode, None);
        let explicit_err = match test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: Some(explicit_strat),
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            Ok(rtt) => {
                return Ok(NodeServiceCheck {
                    service: service.to_string(),
                    host: host.to_string(),
                    ok: true,
                    rtt_ms: Some(rtt),
                    strategy: Some(strategy_name(explicit_strat).to_string()),
                    detail: Some(format!("Bypassed with {}", strategy_name(explicit_strat))),
                });
            }
            Err(e) => e,
        };
        if let Ok(rtt) = test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: None,
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some("direct".to_string()),
                detail: Some("Direct TLS fallback OK".to_string()),
            });
        }
        Err(explicit_err)
    }
}
