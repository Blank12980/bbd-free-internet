use crate::ip_parse::{try_build_ipv4_udp_packet, try_build_ipv6_udp_packet};
use bootfi_model::{FailureClass, LocalCompatProfile, NodeKind};
use bootfi_transport::{socks5_udp_associate, ProxyAuth, ProxyTarget, TransportError};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::health_and_policy::*;
use super::udp_nat_core::*;

pub(super) async fn run_udp_nat_tunnels(ctx: &mut UdpNatSpawnCtx<'_>) {
    let UdpNatSpawnCtx {
        node,
        node_id,
        start,
        outbound_dst_sa,
        tun_dst_sa,
        client_src,
        protector,
        secrets,
        timeout,
        tun_out,
        rx,
        roots,
        has_ipv6,
        allow_os_dns,
        plugin_registry,
        plugin_attachments,
        timing,
        up_bytes,
        down_bytes,
        failure,
    } = ctx;
    let start = *start;
    let node_id = *node_id;
    let protector = *protector;
    let secrets = *secrets;
    let tun_out = *tun_out;
    let roots = *roots;
    let plugin_registry = *plugin_registry;
    let plugin_attachments = *plugin_attachments;
    let timing = &mut **timing;
    let up_bytes = &mut **up_bytes;
    let down_bytes = &mut **down_bytes;
    let failure = &mut **failure;
    let outbound_dst_sa = *outbound_dst_sa;
    let tun_dst_sa = *tun_dst_sa;
    let client_src = *client_src;
    let timeout = *timeout;
    let has_ipv6 = *has_ipv6;
    let allow_os_dns = *allow_os_dns;
    let _ = (plugin_registry, plugin_attachments);
    match &node.kind {
        NodeKind::TrustTunnel(tt) if tt.udp_enabled => {
            let result = async {
                        let pw = tt
                            .password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_trusttunnel_udp(
                            tt,
                            pw,
                            outbound_dst_sa,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data_vec: Vec<u8> = result?.to_vec();
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data_vec,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::Hysteria2(h2) if h2.udp_enabled => {
            let result = async {
                        let pw = secrets
                            .get(&h2.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing Hysteria2 password".into()))?
                            .expose();
                        let sal = h2
                            .salamander_password_ref
                            .as_deref()
                            .and_then(|r| secrets.get(r))
                            .map(|s| s.expose());
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let tunnel = bootfi_transport::connect_hysteria2_udp(
                            h2,
                            pw,
                            sal,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered)?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data = result?;
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::AnyTls(at) if at.udp_enabled => {
            let result = async {
                        let pw = secrets
                            .get(&at.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing AnyTLS password".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_anytls_udp(
                            at,
                            pw,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data_vec: Vec<u8> = result?.to_vec();
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data_vec,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::Warp(w) if w.udp_enabled && w.mode == bootfi_model::WarpMode::MasqueH3 => {
            let result = async {
                        let ep = resolve_host_port(
                            &w.endpoint_host,
                            w.endpoint_port,
                            ResolveHostOpts {
                                allow_ipv6: w.allow_ipv6 && has_ipv6,
                                prefer_ipv4: false,
                                allow_os_fallback: allow_os_dns,
                                allow_private_literal: false,
                            },
                            timeout,
                            protector.as_ref(),
                        )
                        .await
                        .ok_or_else(|| TransportError::Protocol("WARP endpoint unavailable".into()))?;
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let masque_sni = warp_masque_sni(&w.endpoint_host);
                        let mut tunnel = bootfi_transport::masque::connect_udp_h3(
                            ep,
                            masque_sni,
                            outbound_dst_sa,
                            None,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data_vec: Vec<u8> = result?.to_vec();
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data_vec,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::Vless(v) if v.udp_enabled => {
            let result = async {
                        let uuid = secrets
                            .get(&v.uuid_ref)
                            .ok_or_else(|| TransportError::Auth("Missing VLESS UUID secret".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let compat = LocalCompatProfile {
                            desync_mode: v.desync_mode,
                            ..LocalCompatProfile::default()
                        };
                        let mut tunnel = bootfi_transport::connect_vless_udp(
                            v,
                            uuid,
                            &ProxyTarget::SocketAddr(outbound_dst_sa),
                            &compat,
                            &tls,
                            timeout,
                            Arc::clone(protector),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data_vec: Vec<u8> = result?.to_vec();
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data_vec,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::HttpsProxy(proxy) if proxy.connect_udp => {
            let result = async {
                        let address = resolve_host_port(
                            &proxy.host,
                            proxy.port,
                            ResolveHostOpts {
                                allow_ipv6: proxy.allow_ipv6 && has_ipv6,
                                prefer_ipv4: false,
                                allow_os_fallback: allow_os_dns,
                                allow_private_literal: true,
                            },
                            timeout,
                            protector.as_ref(),
                        ).await.ok_or_else(|| TransportError::Protocol("MASQUE proxy unavailable".into()))?;
                        let password = match proxy.password_ref.as_deref() {
                            Some(reference) => secrets.get(reference)
                                .ok_or_else(|| TransportError::Auth("Missing proxy secret".into()))?.expose(),
                            None => "",
                        };
                        let auth = proxy.username.as_deref().map(|user| (user, password));
                        let mut tunnel = bootfi_transport::masque::connect_udp(
                            address, proxy, outbound_dst_sa, auth, roots.to_vec(), timeout, protector.as_ref(),
                        ).await?;
                        let idle = Duration::from_secs(30);
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    tunnel.send(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                result = tokio::time::timeout(idle, tunnel.recv()) => {
                                    let Ok(result) = result else { break };
                                    let data_vec: Vec<u8> = result?.to_vec();
                                    let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, false,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data_vec,
                                    ).await else { continue };
                                    timing.observe(start.elapsed().as_millis() as u32);
                                    let packet = match (tun_dst_sa, client_src) {
                                        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                        _ => None,
                                    };
                                    if let Some(packet) = packet {
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        if !matches!(tokio::time::timeout(timeout, tun_out.send(packet)).await, Ok(Ok(()))) { break; }
                                    }
                                }
                            }
                        }
                        Ok::<_, TransportError>(())
                    }.await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::Socks5(s5) if s5.udp_associate => {
            let Some(proxy_sa) = resolve_host_port(
                &s5.host,
                s5.port,
                ResolveHostOpts {
                    allow_ipv6: s5.allow_ipv6 && has_ipv6,
                    prefer_ipv4: false,
                    allow_os_fallback: allow_os_dns,
                    allow_private_literal: true,
                },
                timeout,
                protector.as_ref(),
            )
            .await
            else {
                *failure = Some(FailureClass::NodeUnavailable);
                return;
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
            match socks5_udp_associate(proxy_sa, auth, timeout, protector.as_ref()).await {
                Err(e) => {
                    *failure = Some(e.failure_class());
                }
                Ok(sess) => {
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            data = rx.recv() => {
                                let Some(data) = data else { break };
                                let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                    plugin_registry, plugin_attachments, true,
                                    bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                ).await else { continue };
                                if !sess.is_control_alive() {
                                    *failure = Some(FailureClass::Network);
                                    break;
                                }
                                *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                if let Err(e) = sess.send_to(&ProxyTarget::SocketAddr(outbound_dst_sa), &filtered).await {
                                    *failure = Some(e.failure_class());
                                    break;
                                }
                            }
                            res = tokio::time::timeout(Duration::from_secs(30), sess.recv_from(&mut buf)) => {
                                match res {
                                    Ok(Ok((peer, _))) if peer!=outbound_dst_sa => continue,
                                    Ok(Ok((_, n))) => {
                                        let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                            plugin_registry, plugin_attachments, false,
                                            bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, buf[..n].to_vec(),
                                        ).await else { continue };
                                        timing.observe(start.elapsed().as_millis() as u32);
                                        *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                        let pkt = match (tun_dst_sa, client_src) {
                                            (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                            (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                            _ => None,
                                        };
                                        if let Some(p) = pkt {
                                            if !matches!(tokio::time::timeout(timeout, tun_out.send(p)).await, Ok(Ok(()))) { break; }
                                        }
                                    }
                                    Ok(Err(e)) => {
                                        *failure = Some(e.failure_class());
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
            }
        }
        _ => {
            *failure = Some(FailureClass::UdpUnsupported);
        }
    }
}
