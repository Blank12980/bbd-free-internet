use crate::ip_parse::{try_build_ipv4_udp_packet, try_build_ipv6_udp_packet};
use bootfi_model::{FailureClass, NodeConfig, NodeId, NodeKind, SecretBundle};
use bootfi_transport::{
    bind_udp_protected, send_udp_with_compat, ProxyTarget, SharedProtector, TransportError,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::types::*;

pub(super) struct UdpNatSpawnCtx<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) node_id: &'a NodeId,
    pub(super) start: Instant,
    pub(super) outbound_dst_sa: SocketAddr,
    pub(super) tun_dst_sa: SocketAddr,
    pub(super) client_src: SocketAddr,
    pub(super) protector: &'a SharedProtector,
    pub(super) secrets: &'a SecretBundle,
    pub(super) timeout: Duration,
    pub(super) tun_out: &'a mpsc::Sender<Vec<u8>>,
    pub(super) rx: &'a mut mpsc::Receiver<Vec<u8>>,
    pub(super) roots: &'a [Vec<u8>],
    pub(super) has_ipv6: bool,
    pub(super) allow_os_dns: bool,
    pub(super) plugin_registry: &'a Arc<bootfi_plugin_host::PluginRegistry>,
    pub(super) plugin_attachments: &'a [bootfi_model::PluginAttachmentConfig],
    pub(super) timing: &'a mut UdpTiming,
    pub(super) up_bytes: &'a mut u64,
    pub(super) down_bytes: &'a mut u64,
    pub(super) failure: &'a mut Option<FailureClass>,
}

pub(super) async fn run_udp_nat_core(ctx: &mut UdpNatSpawnCtx<'_>) -> bool {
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
    let _ = (roots, has_ipv6, allow_os_dns);
    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => {
            let bind_ip = if outbound_dst_sa.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            match bind_udp_protected(SocketAddr::new(bind_ip, 0), protector.as_ref()) {
                Err(_) => {
                    *failure = Some(FailureClass::PolicyDenied);
                }
                Ok(sock) => {
                    let compat_opt = if let NodeKind::LocalCompat(ref c) = node.kind {
                        Some(c.clone())
                    } else {
                        None
                    };
                    let mut buf = vec![0u8; 65_535];
                    loop {
                        tokio::select! {
                            data = rx.recv() => {
                                let Some(data) = data else { break };
                                let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                    plugin_registry,
                                    plugin_attachments,
                                    true,
                                    bootfi_plugin_api::PacketLayer::UdpDatagram,
                                    outbound_dst_sa,
                                    node_id,
                                    data,
                                ).await else {
                                    continue;
                                };
                                *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                let send_res = if let Some(ref c) = compat_opt {
                                    send_udp_with_compat(&sock, outbound_dst_sa, &filtered, c).await
                                } else {
                                    sock.send_to(&filtered, outbound_dst_sa).await
                                };
                                if send_res.is_err() {
                                    *failure = Some(FailureClass::Network);
                                    break;
                                }
                            }
                            res = tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)) => {
                                match res {
                                    Ok(Ok((_, peer))) if peer!=outbound_dst_sa => continue,
                                    Ok(Ok((n, _))) => {
                                        let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                            plugin_registry,
                                            plugin_attachments,
                                            false,
                                            bootfi_plugin_api::PacketLayer::UdpDatagram,
                                            outbound_dst_sa,
                                            node_id,
                                            buf[..n].to_vec(),
                                        ).await else {
                                            continue;
                                        };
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
                                    Ok(Err(_)) => {
                                        *failure = Some(FailureClass::Network);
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
        NodeKind::Plugin(pl) if pl.supports_udp => {
            let result = async {
                        let target = ProxyTarget::SocketAddr(outbound_dst_sa);
                        let dgram = bootfi_transport::connect_plugin_transport_udp(
                            Arc::clone(plugin_registry),
                            pl,
                            &target,
                            secrets,
                            timeout,
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        let mut idle_deadline = tokio::time::Instant::now() + idle;
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry,
                                        plugin_attachments,
                                        true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram,
                                        outbound_dst_sa,
                                        node_id,
                                        data,
                                    ).await else {
                                        continue;
                                    };
                                    idle_deadline = tokio::time::Instant::now() + idle;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                    if dgram.send(filtered).await.is_err() {
                                        break;
                                    }
                                }
                                recv_res = dgram.recv(65_535) => {
                                    match recv_res {
                                        Ok(data) if !data.is_empty() => {
                                            let Some(filtered_in) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                                plugin_registry,
                                                plugin_attachments,
                                                false,
                                                bootfi_plugin_api::PacketLayer::UdpDatagram,
                                                outbound_dst_sa,
                                                node_id,
                                                data,
                                            ).await else {
                                                continue;
                                            };
                                            idle_deadline = tokio::time::Instant::now() + idle;
                                            timing.observe(start.elapsed().as_millis() as u32);
                                            let pkt = match (tun_dst_sa, client_src) {
                                                (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &filtered_in),
                                                (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &filtered_in),
                                                _ => None,
                                            };
                                            if let Some(p) = pkt {
                                                *down_bytes = (*down_bytes).saturating_add(filtered_in.len() as u64);
                                                if !matches!(tokio::time::timeout(timeout, tun_out.send(p)).await, Ok(Ok(()))) { break; }
                                            }
                                        }
                                        Ok(_) => {
                                            if tokio::time::Instant::now() >= idle_deadline {
                                                break;
                                            }
                                            tokio::time::sleep(Duration::from_millis(5)).await;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        dgram.close();
                        Ok::<_, TransportError>(())
                    }
                    .await;
            *failure = result.err().map(|err| err.failure_class());
        }
        NodeKind::TurnRelay(tr) => {
            let result = async {
                        let pw = secrets
                            .get(&tr.password_ref)
                            .ok_or_else(|| TransportError::Auth("Missing TURN password".into()))?
                            .expose();
                        let tls = bootfi_transport::TlsClientProfile {
                            extra_roots_pem: roots.to_vec(),
                            ..bootfi_transport::TlsClientProfile::default()
                        };
                        let alloc = bootfi_transport::allocate_turn_with_tls(
                            tr,
                            pw,
                            outbound_dst_sa,
                            &tls,
                            timeout,
                            protector.as_ref(),
                        )
                        .await?;
                        let idle = Duration::from_secs(30);
                        let mut refresh_tick = tokio::time::interval(Duration::from_secs(240));
                        refresh_tick.tick().await;
                        loop {
                            tokio::select! {
                                data = rx.recv() => {
                                    let Some(data) = data else { break };
                                    let Some(filtered) = crate::plugin_hooks::apply_plugin_packet_filter_udp(
                                        plugin_registry, plugin_attachments, true,
                                        bootfi_plugin_api::PacketLayer::UdpDatagram, outbound_dst_sa, node_id, data,
                                    ).await else { continue };
                                    alloc.send_channel(&filtered).await?;
                                    *up_bytes = (*up_bytes).saturating_add(filtered.len() as u64);
                                }
                                _ = refresh_tick.tick() => {
                                    if alloc.refresh(600, Duration::from_secs(5)).await.is_err() {
                                        break;
                                    }
                                }
                                result = alloc.recv_channel(idle) => {
                                    let Ok(data) = result else { break };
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
        _ => return false,
    }
    true
}
