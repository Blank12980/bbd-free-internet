use crate::ip_parse::try_build_ipv4_udp_packet;
use crate::tun_io::TunHandle;
use bootfi_model::{
    AppOwner, DnsConfig, DnsFallbackMode, NetworkState, NodeConfig, NodeKind, ProfileConfig,
    SecretBundle, TcpDesyncMode, TransportProto,
};
use bootfi_policy::SystemClock;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

use super::super::caches::*;
use super::super::dns_plan::*;
use super::super::health_and_policy::*;
use super::super::pumps::*;
use super::super::types::*;

use bootfi_transport::{build_dns_query, NoopProtector};

#[tokio::test]
async fn iter3_notify_network_change_clears_stale_dns_status(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tun_io::create_channel_tun_pair;

    struct KnownDirectOwner;
    impl OwnerResolver for KnownDirectOwner {
        fn resolve_owner(
            &self,
            _proto: TransportProto,
            _src: SocketAddr,
            _dst: SocketAddr,
        ) -> AppOwner {
            AppOwner::Known {
                uid: 10042,
                package_name: "com.test.direct".to_string(),
            }
        }
    }

    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);

    let (engine_tun, client_tun) = create_channel_tun_pair(64);
    let profile = ProfileConfig {
        dns: DnsConfig::DoH {
            url: format!("https://127.0.0.1:{closed_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
            fallback_mode: DnsFallbackMode::Strict,
            backup_doh: Vec::new(),
            allow_plain_udp_fallback: false,
        },
        ..ProfileConfig::default()
    };
    let cfg = BootfiSessionConfig {
        profile,
        network: NetworkState {
            generation: 1,
            ..NetworkState::default()
        },
        connect_timeout: Duration::from_millis(300),
        ..BootfiSessionConfig::default()
    };
    let handle = BootfiSession::start_with_system_clock(
        cfg,
        TunHandle::Channel(engine_tun),
        Arc::new(NoopProtector),
        Arc::new(KnownDirectOwner),
        Arc::new(NoopEventSink),
    );

    let query = build_dns_query(0x7777, "status-reset.test", 1)?;
    let Some(dns_pkt) = try_build_ipv4_udp_packet(
        std::net::SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 55111),
        std::net::SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53),
        &query,
    ) else {
        return Err("failed to build DNS packet".into());
    };
    client_tun.send(dns_pkt).await?;

    let mut saw_status = false;
    for _ in 0..40 {
        if handle.status().await?.dns_status.is_some() {
            saw_status = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_status, "expected DNS failure to populate dns_status");

    handle
        .notify_network_change(NetworkState {
            generation: 2,
            ..NetworkState::default()
        })
        .await?;
    assert!(
        handle.status().await?.dns_status.is_none(),
        "notify_network_change must clear stale dns_status"
    );
    handle.stop(Duration::from_secs(2)).await;
    Ok(())
}

#[test]
fn pure_session_helpers_cover_url_ports_dns_labels_http_host_and_cache() {
    let def_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1)), 443);
    assert_eq!(
        validated_edge_override(Some("104.16.2.2"), Some(8443), def_sa),
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(104, 16, 2, 2)),
            8443
        ))
    );
    assert_eq!(
        validated_edge_override(Some("127.0.0.1"), None, def_sa),
        None
    );
    assert_eq!(
        validated_edge_override(Some("not-an-ip"), None, def_sa),
        None
    );
    assert_eq!(
        validated_edge_override(None, Some(2053), def_sa),
        Some(SocketAddr::new(def_sa.ip(), 2053))
    );
    assert_eq!(validated_edge_override(None, Some(0), def_sa), None);

    assert_eq!(url_port_hint("wss://relay.example.com/ws"), Some(443));
    assert_eq!(url_port_hint("ws://relay.example.com/ws"), Some(80));
    assert_eq!(
        url_port_hint("https://relay.example.com:8443/xh"),
        Some(8443)
    );
    assert_eq!(
        url_port_hint("http://user@relay.example.com:8080/a"),
        Some(8080)
    );
    assert_eq!(
        parse_cidr_ip("10.88.0.1/24"),
        Some(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)))
    );
    assert_eq!(parse_cidr_ip("invalid"), None);

    assert_eq!(
        parse_doh_url("https://dns.quad9.net:8443/dns-query"),
        ("dns.quad9.net", 8443, "/dns-query")
    );
    assert_eq!(
        parse_doh_url("https://1.1.1.1/dns-query"),
        ("1.1.1.1", 443, "/dns-query")
    );
    assert_eq!(
        dns_transport_label(&DnsConfig::SystemTunnel).0,
        "system_tunnel"
    );
    assert_eq!(
        dns_transport_label(&DnsConfig::PlainUdp {
            servers: vec!["1.1.1.1:53".into()],
        })
        .0,
        "plain_udp"
    );
    assert_eq!(
        dns_transport_label(&DnsConfig::DoT {
            host: "dns.quad9.net".into(),
            port: 853,
            bootstrap_ips: Vec::new(),
            fallback_mode: DnsFallbackMode::Strict,
            backup_doh: Vec::new(),
            allow_plain_udp_fallback: false,
        })
        .0,
        "dot"
    );

    let host_req = b"GET / HTTP/1.1\r\nHost: Example.ORG:443\r\nUser-Agent: x\r\n\r\n";
    assert_eq!(
        extract_http_host_header(host_req).as_deref(),
        Some("example.org")
    );
    assert_eq!(extract_http_host_header(b"GET / HTTP/1.1\r\n\r\n"), None);

    let s5_node = NodeConfig {
        id: "s5".into(),
        name: "S5".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Socks5(bootfi_model::Socks5Config {
            host: "1.2.3.4".into(),
            port: 1080,
            username: None,
            password_ref: None,
            udp_associate: false,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    assert_eq!(node_configured_port(&s5_node), Some(1080));
    assert_eq!(node_configured_port(&NodeConfig::direct_default()), None);

    // Reverse DNS IP->domain cache
    let cache = DomainIpCache::default();
    let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    cache.insert_single(ip, "Example.ORG.", 60, 1_000);
    assert_eq!(cache.lookup(ip, 2_000).as_deref(), Some("example.org"));
    assert!(cache.lookup(ip, 100_000).is_none());
    cache.clear();
    assert!(cache.lookup(ip, 2_000).is_none());
}

#[tokio::test]
async fn full_in_memory_session_exercises_commands_dns_udp_nat_tcp_and_blocks() {
    use crate::ip_parse::{build_ipv4_udp_packet, parse_ip_packet};
    use crate::tun_io::{create_channel_tun_pair, TunHandle};
    use bootfi_model::{
        AppRule, AppRuleKind, KillSwitchMode, LanPolicy, PreviewDestinationKind, PreviewOwnerKind,
        PreviewRouteRequest, PreviewSource,
    };
    use bootfi_transport::socket::NoopProtector;
    use std::net::SocketAddrV4;
    use tokio::net::{TcpListener, UdpSocket};

    struct MapOwner;
    impl OwnerResolver for MapOwner {
        fn resolve_owner(
            &self,
            _proto: TransportProto,
            _src: SocketAddr,
            dst: SocketAddr,
        ) -> AppOwner {
            if dst.port() == 9999 {
                AppOwner::Known {
                    uid: 10050,
                    package_name: "com.blocked.app".to_string(),
                }
            } else {
                AppOwner::Known {
                    uid: 10042,
                    package_name: "com.allowed.app".to_string(),
                }
            }
        }
    }

    // Loopback DNS server answering A queries for example.com -> 203.0.113.10
    let Ok(dns_srv) = UdpSocket::bind("127.0.0.1:0").await else {
        panic!("dns bind");
    };
    let Ok(dns_addr) = dns_srv.local_addr() else {
        panic!("dns addr");
    };
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_srv.recv_from(&mut buf).await {
            if n >= 12 {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&[0xc0, 0x0c]);
                resp.extend_from_slice(&1u16.to_be_bytes()); // A
                resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&[203, 0, 113, 10]);
                let _ = dns_srv.send_to(&resp, peer).await;
            }
        }
    });

    // Loopback UDP echo server
    let Ok(udp_echo) = UdpSocket::bind("127.0.0.1:0").await else {
        panic!("udp echo bind");
    };
    let Ok(udp_echo_addr) = udp_echo.local_addr() else {
        panic!("udp echo addr");
    };
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    // Loopback TCP echo server
    let Ok(tcp_echo) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("tcp echo bind");
    };
    let Ok(tcp_echo_addr) = tcp_echo.local_addr() else {
        panic!("tcp echo addr");
    };
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                        let _ = s.shutdown().await;
                    }
                }
            });
        }
    });

    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::AutoDirectAllowed,
        lan_policy: LanPolicy::Block,
        allow_ipv6: false,
        dns: DnsConfig::SystemTunnel,
        ..ProfileConfig::default()
    };
    profile.app_rules.insert(
        "com.blocked.app".to_string(),
        AppRule {
            kind: AppRuleKind::Blocked,
            quality: bootfi_model::QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );

    let test_net_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let mut connect_map = HashMap::new();
    connect_map.insert(test_net_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));

    let (eng_tun, cli_tun) = create_channel_tun_pair(64);
    let cfg = BootfiSessionConfig {
        session_id: 77,
        profile: profile.clone(),
        direct_dns_server: Some(dns_addr),
        connect_addr_map: connect_map,
        pcap_capture_enabled: true,
        pcap_redact_payload: true,
        ..BootfiSessionConfig::default()
    };
    let handle = BootfiSession::start(
        cfg,
        TunHandle::Channel(eng_tun),
        Arc::new(NoopProtector),
        Arc::new(MapOwner),
        Arc::new(NoopEventSink),
        Arc::new(SystemClock),
    );

    let Ok(st) = handle.status().await else {
        panic!("status");
    };
    assert!(st.active);

    let preview_req = PreviewRouteRequest {
        preview_schema_version: bootfi_model::SUPPORTED_PREVIEW_SCHEMA_VERSION,
        source: PreviewSource::ActiveSession,
        own_package_name: "org.bootfi.android".into(),
        owner: PreviewOwnerKind::KnownApp {
            package_name: "com.blocked.app".into(),
            installed: true,
        },
        proto: TransportProto::Tcp,
        destination: PreviewDestinationKind::PublicV4,
        dst_port: Some(443),
        now_ms: 1_000,
        profile: None,
        network: NetworkState::default(),
        domain: None,
    };
    assert!(handle.preview_route(preview_req).await.is_ok());

    // 1. Send UDP DNS query to TUN DNS IP (10.88.0.2:53)
    let Ok(dns_q) = bootfi_transport::build_dns_query(0x3344, "example.com", 1) else {
        panic!("dns_q");
    };
    let dns_pkt = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 51000),
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53),
        &dns_q,
    );
    let _ = cli_tun.send(dns_pkt.clone()).await;
    let dns_reply = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await;
    assert!(matches!(dns_reply, Ok(Some(ref p)) if p.len() > 28));
    // Second identical DNS query exercises isolated DNS cache hit path.
    let _ = cli_tun.send(dns_pkt).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await;

    // 2. Send blocked-app TCP SYN -> expects TCP RST reply
    let mut blocked_syn = vec![0u8; 40];
    blocked_syn[0] = 0x45;
    blocked_syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    blocked_syn[8] = 64;
    blocked_syn[9] = 6;
    blocked_syn[12..16].copy_from_slice(&[10, 88, 0, 1]);
    blocked_syn[16..20].copy_from_slice(&[203, 0, 113, 10]);
    blocked_syn[20..22].copy_from_slice(&52000u16.to_be_bytes());
    blocked_syn[22..24].copy_from_slice(&9999u16.to_be_bytes());
    blocked_syn[32] = 0x50;
    blocked_syn[33] = 0x02;
    let _ = cli_tun.send(blocked_syn).await;
    let rst_reply = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await;
    assert!(matches!(rst_reply, Ok(Some(ref p)) if p.len() == 40 && (p[33] & 0x04) != 0));

    // 3. Send LAN TCP SYN (192.168.1.1:443) -> blocked by LanPolicy::Block -> RST
    let mut lan_syn = vec![0u8; 40];
    lan_syn[0] = 0x45;
    lan_syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    lan_syn[8] = 64;
    lan_syn[9] = 6;
    lan_syn[12..16].copy_from_slice(&[10, 88, 0, 1]);
    lan_syn[16..20].copy_from_slice(&[192, 168, 1, 1]);
    lan_syn[20..22].copy_from_slice(&52001u16.to_be_bytes());
    lan_syn[22..24].copy_from_slice(&443u16.to_be_bytes());
    lan_syn[32] = 0x50;
    lan_syn[33] = 0x02;
    let _ = cli_tun.send(lan_syn).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await;

    // 4. Send allowed UDP datagram mapped via connect_addr_map -> loopback UDP echo
    let udp_data = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 53000),
        SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), udp_echo_addr.port()),
        b"udp-nat-echo",
    );
    let _ = cli_tun.send(udp_data).await;
    let udp_reply = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await;
    assert!(matches!(
        udp_reply,
        Ok(Some(ref p)) if parse_ip_packet(p).is_some_and(|ip| &p[ip.payload_offset..] == b"udp-nat-echo")
    ));

    // 5. Send allowed TCP SYN mapped to loopback TCP echo -> drive handshake + payload
    let mut ok_syn = vec![0u8; 40];
    ok_syn[0] = 0x45;
    ok_syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    ok_syn[8] = 64;
    ok_syn[9] = 6;
    ok_syn[12..16].copy_from_slice(&[10, 88, 0, 1]);
    ok_syn[16..20].copy_from_slice(&[203, 0, 113, 10]);
    ok_syn[20..22].copy_from_slice(&54000u16.to_be_bytes());
    ok_syn[22..24].copy_from_slice(&tcp_echo_addr.port().to_be_bytes());
    ok_syn[24..28].copy_from_slice(&1000u32.to_be_bytes());
    ok_syn[32] = 0x50;
    ok_syn[33] = 0x02;
    let _ = cli_tun.send(ok_syn).await;
    if let Ok(Some(syn_ack)) = tokio::time::timeout(Duration::from_secs(2), cli_tun.recv()).await {
        if syn_ack.len() >= 40 && (syn_ack[33] & 0x12) == 0x12 {
            let sa_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);
            let mut http_seg = vec![0u8; 40];
            http_seg[0] = 0x45;
            let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
            let total = (40 + payload.len()) as u16;
            http_seg[2..4].copy_from_slice(&total.to_be_bytes());
            http_seg[8] = 64;
            http_seg[9] = 6;
            http_seg[12..16].copy_from_slice(&[10, 88, 0, 1]);
            http_seg[16..20].copy_from_slice(&[203, 0, 113, 10]);
            http_seg[20..22].copy_from_slice(&54000u16.to_be_bytes());
            http_seg[22..24].copy_from_slice(&tcp_echo_addr.port().to_be_bytes());
            http_seg[24..28].copy_from_slice(&1001u32.to_be_bytes());
            http_seg[28..32].copy_from_slice(&sa_seq.wrapping_add(1).to_be_bytes());
            http_seg[32] = 0x50;
            http_seg[33] = 0x18; // PSH|ACK
            http_seg.extend_from_slice(payload);
            let _ = cli_tun.send(http_seg).await;
            let _ = tokio::time::timeout(Duration::from_millis(500), cli_tun.recv()).await;
        }
    }

    // 6. Export PCAP, notify network change, update policy, stop session.
    let pcap = handle.export_pcap().await;
    assert!(matches!(pcap, Ok(Some(ref b)) if b.len() > 24));
    assert!(handle
        .notify_network_change(NetworkState {
            generation: 2,
            transport: bootfi_model::NetworkTransportKind::Cellular,
            ..NetworkState::default()
        })
        .await
        .is_ok());
    profile.revision = 2;
    assert!(handle
        .update_policy(profile, SecretBundle::default())
        .await
        .is_ok());
    handle.stop(Duration::from_secs(2)).await;

    dns_task.abort();
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn session_utility_helpers_and_pump_generic_stream_work() {
    assert!(is_strict_dns_config(&DnsConfig::DoH {
        url: "https://1.1.1.1/dns-query".into(),
        bootstrap_ips: Vec::new(),
        fallback_mode: DnsFallbackMode::Strict,
        backup_doh: Vec::new(),
        allow_plain_udp_fallback: false,
    }));
    assert!(!is_strict_dns_config(&DnsConfig::SystemTunnel));
    assert!(allow_os_dns_fallback(&ProfileConfig::default()));
    assert_eq!(
        warp_masque_sni("162.159.198.2"),
        "consumer-masque.cloudflareclient.com"
    );
    assert_eq!(
        warp_masque_sni("custom.warp.example"),
        "custom.warp.example"
    );
    assert_eq!(
        parse_plugin_desync_mode("raw_split"),
        Some(TcpDesyncMode::RawSplit)
    );
    assert_eq!(parse_plugin_desync_mode("nonexistent"), None);

    // pump_generic_stream bidirectionally copies bytes and propagates EOF.
    let (mut cli, mut srv) = tokio::io::duplex(256);
    let (to_up_tx, mut to_up_rx) = mpsc::channel(8);
    let (from_up_tx, mut from_up_rx) = mpsc::channel(8);
    let wake = Notify::new();
    let peer = tokio::spawn(async move {
        let mut b = [0u8; 5];
        let _ = srv.read_exact(&mut b).await;
        let _ = srv.write_all(&b).await;
        let _ = srv.shutdown().await;
    });
    assert!(to_up_tx.send(b"hello".to_vec()).await.is_ok());
    assert!(to_up_tx.send(Vec::new()).await.is_ok());
    let (up, down, err) = pump_generic_stream(&mut cli, &mut to_up_rx, &from_up_tx, &wake).await;
    assert_eq!(up, 5);
    assert_eq!(down, 5);
    assert!(err.is_none());
    assert_eq!(from_up_rx.recv().await.as_deref(), Some(&b"hello"[..]));
    let _ = peer.await;
}
