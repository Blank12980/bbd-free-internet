//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{FailureClass, NodeConfig, NodeKind, NodeServiceCheck, SecretBundle};
use bootfi_transport::{
    connect_tcp_protected, http_connect, https_connect, socks5_connect, socks5_udp_associate,
    ProxyAuth, ProxyTarget, SharedProtector, TlsClientProfile, TransportError, WireGuardTunnel,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::compat_probe::*;
use crate::compat_probe_service::probe_compat_service;
use crate::node_probe_tunnels::probe_tunnel_node_async;
use crate::runtime::*;

pub(super) async fn probe_node_async_with_plugins(
    node: &NodeConfig,
    secrets: &SecretBundle,
    protector: SharedProtector,
    plugin_registry: Option<Arc<bootfi_plugin_host::PluginRegistry>>,
) -> ProbeNodeResponse {
    let timeout = Duration::from_secs(4);
    let started = Instant::now();
    let probe_target_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

    match &node.kind {
        NodeKind::Direct => {
            const FOREIGN_PROBES: [SocketAddr; 4] = [
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(194, 242, 2, 2)), 443),
            ];
            let mut set = tokio::task::JoinSet::new();
            for addr in FOREIGN_PROBES {
                let prot_c = Arc::clone(&protector);
                set.spawn(async move {
                    connect_tcp_protected(addr, timeout, prot_c.as_ref(), true).await
                });
            }
            let mut any_ok = false;
            let mut last_err: Option<TransportError> = None;
            while let Some(joined) = set.join_next().await {
                if let Ok(res) = joined {
                    match res {
                        Ok(_) => {
                            any_ok = true;
                            set.abort_all();
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            if any_ok {
                ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: true,
                    ipv4: true,
                    ipv6: false,
                    encrypted: false,
                    remote_dns: false,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                }
            } else {
                let domestic_addr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(77, 88, 55, 242)), 443);
                if connect_tcp_protected(
                    domestic_addr,
                    Duration::from_secs(2),
                    protector.as_ref(),
                    true,
                )
                .await
                .is_ok()
                {
                    ProbeNodeResponse::err(
                        false,
                        Some(FailureClass::Network),
                        "carrier_foreign_ip_restricted".to_string(),
                    )
                } else if let Some(e) = last_err {
                    ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string())
                } else {
                    ProbeNodeResponse::err(
                        false,
                        Some(FailureClass::Network),
                        "Direct egress timed out".to_string(),
                    )
                }
            }
        }
        NodeKind::LocalCompat(compat) => {
            let targets: Vec<(&'static str, &'static str, bool, bool)> =
                if node.id.contains("video") {
                    vec![
                        ("YouTube", "www.youtube.com", true, false),
                        ("YouTube App API", "youtubei.googleapis.com", false, false),
                        ("YouTube CDN", "redirector.googlevideo.com", false, false),
                    ]
                } else if node.id.contains("messengers") {
                    vec![
                        ("Telegram", "kws2.web.telegram.org", false, true),
                        ("WhatsApp", "www.whatsapp.com", true, false),
                        ("WhatsApp Media", "mmg.whatsapp.net", false, false),
                    ]
                } else if node.id.contains("discord") {
                    vec![
                        ("Discord", "discord.com", false, false),
                        ("Discord GW", "gateway.discord.gg", false, false),
                    ]
                } else {
                    vec![
                        ("YouTube", "www.youtube.com", true, false),
                        ("Telegram", "kws2.web.telegram.org", false, true),
                        ("Discord", "discord.com", false, false),
                    ]
                };

            let target_count = targets.len();
            let mut set = tokio::task::JoinSet::new();
            for (idx, (svc, host, body, ws)) in targets.into_iter().enumerate() {
                let compat_c = compat.clone();
                let prot_c = Arc::clone(&protector);
                set.spawn(async move {
                    let check = probe_compat_service(svc, host, body, ws, &compat_c, prot_c).await;
                    (idx, check)
                });
            }
            let mut ordered: Vec<Option<NodeServiceCheck>> = vec![None; target_count];
            while let Some(joined) = set.join_next().await {
                if let Ok((idx, check)) = joined {
                    if idx < ordered.len() {
                        ordered[idx] = Some(check);
                    }
                }
            }
            let service_checks: Vec<NodeServiceCheck> = ordered.into_iter().flatten().collect();
            let ok_count = service_checks.iter().filter(|c| c.ok).count();
            let total = service_checks.len();
            let avg_rtt = {
                let sum: u32 = service_checks.iter().filter_map(|c| c.rtt_ms).sum();
                if ok_count > 0 {
                    Some(sum / (ok_count as u32))
                } else {
                    None
                }
            };
            let error = if ok_count == 0 {
                Some("all_services_blocked".to_string())
            } else if ok_count < total {
                Some(format!("partial: {ok_count}/{total}"))
            } else {
                None
            };

            ProbeNodeResponse {
                ok: ok_count > 0,
                rtt_ms: avg_rtt.or_else(|| Some(started.elapsed().as_millis() as u32)),
                tcp: ok_count > 0,
                udp: !compat.block_quic_443 || compat.udp_voice_compat,
                ipv4: true,
                ipv6: !compat.prefer_ipv4,
                encrypted: false,
                remote_dns: false,
                failure_class: (ok_count == 0).then_some(FailureClass::Network),
                error,
                service_checks,
            }
        }
        NodeKind::WireGuard(wg) => {
            let peer_sa = match resolve_probe_addr(
                &wg.endpoint_host,
                wg.endpoint_port,
                wg.local_ipv6.is_some(),
                protector.as_ref(),
            )
            .await
            {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(true, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let tun = match WireGuardTunnel::new(wg, secrets, peer_sa, protector.as_ref()) {
                Ok(t) => t,
                Err(e) => {
                    return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string())
                }
            };
            if let Err(e) = tun.send_handshake_initiation().await {
                return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string());
            }
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return ProbeNodeResponse::err(
                        true,
                        Some(FailureClass::Network),
                        "WireGuard handshake timed out",
                    );
                }
                match tun.recv_and_decapsulate(remaining).await {
                    Ok(_) if tun.is_handshake_established() => {
                        return ProbeNodeResponse {
                            ok: true,
                            rtt_ms: Some(started.elapsed().as_millis() as u32),
                            tcp: true,
                            udp: true,
                            ipv4: wg.local_ipv4.is_some(),
                            ipv6: wg.local_ipv6.is_some(),
                            encrypted: true,
                            remote_dns: true,
                            failure_class: None,
                            error: None,
                            service_checks: Vec::new(),
                        };
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string())
                    }
                }
            }
        }
        NodeKind::Socks5(s5) => {
            let sa = match resolve_probe_addr(&s5.host, s5.port, s5.allow_ipv6, protector.as_ref())
                .await
            {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(false, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let pw = match s5.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            false,
                            Some(FailureClass::Auth),
                            "Missing SOCKS5 password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = s5.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
                allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
            });
            let target = if s5.remote_dns {
                ProxyTarget::Domain {
                    host: "example.com".to_string(),
                    port: 443,
                }
            } else {
                ProxyTarget::SocketAddr(probe_target_v4)
            };
            match socks5_connect(sa, &target, auth.clone(), timeout, protector.as_ref()).await {
                Ok(_) => {
                    let udp_ok = if s5.udp_associate {
                        match socks5_udp_associate(sa, auth, timeout, protector.as_ref()).await {
                            Ok(_) => true,
                            Err(TransportError::Auth(msg)) => {
                                return ProbeNodeResponse::err(
                                    false,
                                    Some(FailureClass::Auth),
                                    msg,
                                );
                            }
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    ProbeNodeResponse {
                        ok: true,
                        rtt_ms: Some(started.elapsed().as_millis() as u32),
                        tcp: true,
                        udp: udp_ok,
                        ipv4: true,
                        ipv6: s5.allow_ipv6,
                        encrypted: false,
                        remote_dns: s5.remote_dns,
                        failure_class: None,
                        error: None,
                        service_checks: Vec::new(),
                    }
                }
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::HttpProxy(hp) => {
            let sa = match resolve_probe_addr(&hp.host, hp.port, hp.allow_ipv6, protector.as_ref())
                .await
            {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(false, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let pw = match hp.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            false,
                            Some(FailureClass::Auth),
                            "Missing HTTP proxy password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = hp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
                allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
            });
            match http_connect(
                sa,
                &ProxyTarget::SocketAddr(probe_target_v4),
                auth,
                timeout,
                protector.as_ref(),
            )
            .await
            {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: hp.allow_ipv6,
                    encrypted: false,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            let sa =
                match resolve_probe_addr(&hsp.host, hsp.port, hsp.allow_ipv6, protector.as_ref())
                    .await
                {
                    Ok(sa) => sa,
                    Err(msg) => {
                        return ProbeNodeResponse::err(
                            true,
                            Some(FailureClass::NodeUnavailable),
                            msg,
                        )
                    }
                };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let pw = match hsp.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            true,
                            Some(FailureClass::Auth),
                            "Missing HTTPS proxy password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = hsp.username.as_deref().map(|u| (u, pw));
            let target = ProxyTarget::SocketAddr(probe_target_v4);
            let tls = TlsClientProfile::default();
            let first =
                https_connect(sa, sni, &target, auth, &tls, timeout, protector.as_ref()).await;
            let final_res = match first {
                Ok(s) => Ok(s),
                Err(err)
                    if hsp.allow_classical_curves_fallback
                        && !matches!(err, TransportError::TlsCert(_) | TransportError::Auth(_)) =>
                {
                    let fallback_tls = TlsClientProfile {
                        classical_curves_only: true,
                        extra_roots_pem: Vec::new(),
                        ..TlsClientProfile::default()
                    };
                    https_connect(
                        sa,
                        sni,
                        &target,
                        auth,
                        &fallback_tls,
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                }
                Err(err) => Err(err),
            };
            match final_res {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: hsp.connect_udp
                        && bootfi_transport::masque::connect_udp(
                            sa,
                            hsp,
                            probe_target_v4,
                            auth,
                            Vec::new(),
                            timeout,
                            protector.as_ref(),
                        )
                        .await
                        .is_ok(),
                    ipv4: true,
                    ipv6: hsp.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        _ => probe_tunnel_node_async(node, secrets, protector, plugin_registry).await,
    }
}
