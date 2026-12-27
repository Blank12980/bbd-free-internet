//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{LocalCompatProfile, NodeServiceCheck, TcpDesyncMode};
use bootfi_transport::{
    build_ws_relay_request_path, candidate_gateway_ips_with_overrides,
    cloudflare_relay_edge_fallbacks, connect_tcp_protected, connect_tcp_protected_with_opts,
    connect_tls_stream, discover_reachable_cloudflare_edge, discover_reachable_google_gfe_ip,
    discover_reachable_whatsapp_vip_ip, is_cloudflare_discord_eligible_host,
    is_google_gfe_eligible_host, is_same_whatsapp_blocked_prefix, is_whatsapp_chat_host,
    is_whatsapp_mmx_eligible_host, parse_telegram_ws_relay_url, probe_cf_proxy_for_dc,
    probe_telegram_ws_e2e_over_stream, resolve_sni_override_mode, resolve_strategy, strategy_name,
    strategy_tcp_mss, strategy_tcp_window_clamp, whatsapp_chat_fallback_addrs,
    DesyncFirstWriteStream, DesyncStrategy, MaybeDesyncStream, SharedProtector, TelegramWsStream,
    TlsClientProfile, CLOUDFLARE_ALT_HTTPS_PORTS, WAVE1_STRATEGIES,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::compat_probe::*;

pub(super) async fn probe_compat_service(
    service: &str,
    host: &str,
    check_body: bool,
    check_ws: bool,
    compat: &LocalCompatProfile,
    protector: SharedProtector,
) -> NodeServiceCheck {
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mode_override =
        resolve_sni_override_mode(Some(host), &compat.sni_strategy_map).or_else(|| {
            if check_ws {
                compat
                    .sni_strategy_map
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                    .map(|(_, &m)| m)
            } else {
                None
            }
        });
    let effective_mode = mode_override.unwrap_or(compat.desync_mode);

    let candidate_strategies: Vec<DesyncStrategy> = if effective_mode == TcpDesyncMode::Auto {
        WAVE1_STRATEGIES.to_vec()
    } else {
        vec![resolve_strategy(effective_mode, None)]
    };

    if check_ws {
        let candidate_ips = candidate_gateway_ips_with_overrides(
            2,
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220)),
            &compat.telegram_dc_ips,
        );
        let mut domains = TelegramWsStream::candidate_domains(2, false);
        domains.truncate(2);
        let mut last_err = "Telegram WS unreachable".to_string();
        let ws_deadline = tokio::time::Instant::now() + Duration::from_secs(7);
        for ip in candidate_ips.into_iter().take(2) {
            if tokio::time::Instant::now() >= ws_deadline {
                break;
            }
            if connect_tcp_protected(
                SocketAddr::new(ip, 443),
                Duration::from_millis(1200),
                protector.as_ref(),
                true,
            )
            .await
            .is_err()
            {
                last_err = format!("TCP 443 unreachable ({ip})");
                continue;
            }
            for dom in &domains {
                let rem = ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                // Try direct TLS first before desync strategies.
                if let Ok(rtt) = test_single_compat_service_attempt(
                    CompatServiceProbeTarget {
                        ip,
                        port: 443,
                        host: dom.clone(),
                        compat: compat.clone(),
                        strategy: None,
                        check_body: false,
                        check_ws: true,
                    },
                    &tls_profile,
                    protector.as_ref(),
                )
                .await
                {
                    return NodeServiceCheck {
                        service: service.to_string(),
                        host: dom.clone(),
                        ok: true,
                        rtt_ms: Some(rtt),
                        strategy: Some("direct".to_string()),
                        detail: Some(format!("WS 101 + MTProto OK ({ip})")),
                    };
                }
                let wave_rem = ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                if wave_rem.is_zero() {
                    break;
                }
                let mut set = tokio::task::JoinSet::new();
                for &strat in &candidate_strategies {
                    let dom_c = dom.clone();
                    let compat_c = compat.clone();
                    let tls_c = tls_profile.clone();
                    let prot_c = Arc::clone(&protector);
                    set.spawn(async move {
                        let res = test_single_compat_service_attempt(
                            CompatServiceProbeTarget {
                                ip,
                                port: 443,
                                host: dom_c,
                                compat: compat_c,
                                strategy: Some(strat),
                                check_body: false,
                                check_ws: true,
                            },
                            &tls_c,
                            prot_c.as_ref(),
                        )
                        .await;
                        (strat, res)
                    });
                }
                while !set.is_empty() {
                    let step_rem =
                        ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if step_rem.is_zero() {
                        set.abort_all();
                        break;
                    }
                    match tokio::time::timeout(step_rem, set.join_next()).await {
                        Ok(Some(Ok((strat, Ok(rtt))))) => {
                            set.abort_all();
                            return NodeServiceCheck {
                                service: service.to_string(),
                                host: dom.clone(),
                                ok: true,
                                rtt_ms: Some(rtt),
                                strategy: Some(strategy_name(strat).to_string()),
                                detail: Some(format!("WS 101 + MTProto OK ({ip})")),
                            };
                        }
                        Ok(Some(Ok((_, Err(e))))) => last_err = e,
                        Ok(Some(Err(_))) => continue,
                        Ok(None) | Err(_) => {
                            set.abort_all();
                            break;
                        }
                    }
                }
            }
        }
        if let Some(relay) = compat
            .telegram_ws_relay_url
            .as_deref()
            .and_then(parse_telegram_ws_relay_url)
        {
            let mut relay_ips = Vec::new();
            if let Some(ip) =
                resolve_host_protected_doh(&relay.host, &tls_profile, &protector).await
            {
                relay_ips.push(ip);
            }
            for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
                if !relay_ips.contains(&edge_ip) {
                    relay_ips.push(edge_ip);
                }
            }
            let relay_path = build_ws_relay_request_path(&relay.base_path, &domains[0]);
            for ip in relay_ips.into_iter().take(3) {
                for strat_opt in std::iter::once(None)
                    .chain(candidate_strategies.iter().copied().take(4).map(Some))
                {
                    let started = Instant::now();
                    let timeout = Duration::from_millis(2000);
                    let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
                    let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
                    let Ok(tcp) = connect_tcp_protected_with_opts(
                        SocketAddr::new(ip, relay.port),
                        timeout,
                        protector.as_ref(),
                        true,
                        mss,
                        win_clamp,
                    )
                    .await
                    else {
                        break;
                    };
                    if relay.use_tls {
                        let maybe = match strat_opt {
                            Some(strat) => MaybeDesyncStream::Desync(Box::new(
                                DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                            )),
                            None => MaybeDesyncStream::Plain(tcp),
                        };
                        if let Ok(mut tls) =
                            connect_tls_stream(maybe, &relay.host, &tls_profile, timeout).await
                        {
                            if probe_telegram_ws_e2e_over_stream(
                                &mut tls,
                                &relay.host,
                                &relay_path,
                                Some(&domains[0]),
                                2,
                                timeout,
                            )
                            .await
                            .is_ok()
                            {
                                return NodeServiceCheck {
                                    service: service.to_string(),
                                    host: relay.host.clone(),
                                    ok: true,
                                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                                    strategy: Some(
                                        strat_opt
                                            .map(|s| format!("ws_relay+{}", strategy_name(s)))
                                            .unwrap_or_else(|| "ws_relay".to_string()),
                                    ),
                                    detail: Some(format!("WS Relay 101 + MTProto OK ({ip})")),
                                };
                            }
                        }
                    } else {
                        let mut tcp = tcp;
                        if probe_telegram_ws_e2e_over_stream(
                            &mut tcp,
                            &relay.host,
                            &relay_path,
                            Some(&domains[0]),
                            2,
                            timeout,
                        )
                        .await
                        .is_ok()
                        {
                            return NodeServiceCheck {
                                service: service.to_string(),
                                host: relay.host.clone(),
                                ok: true,
                                rtt_ms: Some(started.elapsed().as_millis() as u32),
                                strategy: Some("ws_relay_http".to_string()),
                                detail: Some(format!("WS Relay 101 + MTProto OK ({ip})")),
                            };
                        }
                    }
                }
            }
        }
        if compat.telegram_cf_proxy_enabled {
            if let Some(hit) = probe_cf_proxy_for_dc(
                2,
                compat,
                &tls_profile,
                Duration::from_millis(2200),
                protector.as_ref(),
            )
            .await
            {
                let strat_label = match hit.strategy {
                    Some(s) => format!("cf_ws{}+{}", hit.port, strategy_name(s)),
                    None => format!("cf_ws{}", hit.port),
                };
                let transport_tag = if hit.use_tls {
                    format!("WSS/{}", hit.port)
                } else {
                    format!("WS/{}", hit.port)
                };
                return NodeServiceCheck {
                    service: service.to_string(),
                    host: hit.host,
                    ok: true,
                    rtt_ms: Some(hit.rtt_ms),
                    strategy: Some(strat_label),
                    detail: Some(format!(
                        "CF Proxy {} 101 + MTProto OK ({} @ {})",
                        transport_tag, hit.domain, hit.edge_ip
                    )),
                };
            }
        }
        return NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: false,
            rtt_ms: None,
            strategy: None,
            detail: Some(last_err),
        };
    }

    let ips = resolve_host_ips_protected_doh(host, &tls_profile, &protector).await;
    if ips.is_empty() {
        return NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: false,
            rtt_ms: None,
            strategy: None,
            detail: Some("DNS lookup failed".to_string()),
        };
    }

    let mut reachable_ip = race_tcp_443(&ips, Duration::from_millis(1500), &protector).await;
    let mut probe_port: u16 = 443;
    let mut used_gfe_fallback = false;
    let mut used_wa_vip_fallback = false;
    if reachable_ip.is_none() {
        if is_google_gfe_eligible_host(host) {
            reachable_ip = discover_reachable_google_gfe_ip(
                ips[0],
                443,
                &[],
                Duration::from_millis(1600),
                Arc::clone(&protector),
            )
            .await;
            if reachable_ip.is_some() {
                used_gfe_fallback = true;
            }
        } else if is_whatsapp_mmx_eligible_host(host) {
            reachable_ip = discover_reachable_whatsapp_vip_ip(
                &ips,
                443,
                &[],
                Duration::from_millis(1800),
                Arc::clone(&protector),
            )
            .await;
            if reachable_ip.is_some() {
                used_wa_vip_fallback = true;
            }
        } else if is_cloudflare_discord_eligible_host(host) {
            let cf_edges = discover_reachable_cloudflare_edge(
                Some(ips[0]),
                &CLOUDFLARE_ALT_HTTPS_PORTS,
                Duration::from_millis(1500),
                Arc::clone(&protector),
            )
            .await;
            if let Some(edge) = cf_edges.first().copied() {
                reachable_ip = Some(edge.ip());
                probe_port = edge.port();
            }
        } else if is_whatsapp_chat_host(host) {
            for addr in whatsapp_chat_fallback_addrs(ips[0], 443)
                .into_iter()
                .take(4)
            {
                if connect_tcp_protected(
                    addr,
                    Duration::from_millis(1400),
                    protector.as_ref(),
                    true,
                )
                .await
                .is_ok()
                {
                    reachable_ip = Some(addr.ip());
                    probe_port = addr.port();
                    used_wa_vip_fallback = true;
                    break;
                }
            }
        }
    }
    let ip = reachable_ip.unwrap_or(ips[0]);

    let first_res = probe_compat_service_on_ip(
        CompatServiceIpProbe {
            service,
            host,
            ip,
            port: probe_port,
            check_body,
            effective_mode,
            used_gfe_fallback,
            used_wa_vip_fallback,
            compat,
        },
        &tls_profile,
        &protector,
    )
    .await;
    if let Ok(check) = first_res {
        return check;
    }
    let last_err = match first_res {
        Err(e) => e,
        Ok(_) => String::new(),
    };

    let alt_ips: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|&cand| !is_same_whatsapp_blocked_prefix(cand, ip))
        .collect();
    let mut alt_used_wa_vip = false;
    let mut alt_port = 443u16;
    let mut alt_ip = race_tcp_443(&alt_ips, Duration::from_millis(1500), &protector).await;
    if alt_ip.is_none() && is_whatsapp_mmx_eligible_host(host) {
        alt_ip = discover_reachable_whatsapp_vip_ip(
            &[ip],
            443,
            &[],
            Duration::from_millis(1800),
            Arc::clone(&protector),
        )
        .await;
        if alt_ip.is_some() {
            alt_used_wa_vip = true;
        }
    } else if alt_ip.is_none() && is_cloudflare_discord_eligible_host(host) {
        let cf_edges = discover_reachable_cloudflare_edge(
            Some(ip),
            &CLOUDFLARE_ALT_HTTPS_PORTS,
            Duration::from_millis(1500),
            Arc::clone(&protector),
        )
        .await;
        if let Some(edge) = cf_edges.first().copied() {
            alt_ip = Some(edge.ip());
            alt_port = edge.port();
        }
    }
    if let Some(cand_ip) = alt_ip {
        if let Ok(check) = probe_compat_service_on_ip(
            CompatServiceIpProbe {
                service,
                host,
                ip: cand_ip,
                port: alt_port,
                check_body,
                effective_mode,
                used_gfe_fallback: false,
                used_wa_vip_fallback: alt_used_wa_vip,
                compat,
            },
            &tls_profile,
            &protector,
        )
        .await
        {
            return check;
        }
    }

    NodeServiceCheck {
        service: service.to_string(),
        host: host.to_string(),
        ok: false,
        rtt_ms: None,
        strategy: None,
        detail: Some(last_err),
    }
}
