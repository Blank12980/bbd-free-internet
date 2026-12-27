use crate::ip_parse::parse_ip_packet;
use crate::tun_io::TunHandle;
use bootfi_model::{
    AppOwner, IpFamily, LocalCompatProfile, NodeConfig, NodeKind, QualityProfile, TcpDesyncMode,
    TransportProto,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::super::tcp_compat_flow::*;
use super::super::tcp_compat_tg_wa::InitialCompatArgs;
use super::super::types::*;

use bootfi_transport::NoopProtector;
use tokio::net::TcpListener;

#[tokio::test]
async fn whatsapp_port443_binary_without_domain_cache_bypasses_oob_desync(
) -> Result<(), Box<dyn std::error::Error>> {
    let non_wa_binary = [0x99u8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00];
    assert!(should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        false,
        None,
        443,
        Some("whatsapp"),
    ));
    assert!(should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        false,
        None,
        5222,
        Some("whatsapp"),
    ));
    assert!(!should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        false,
        None,
        8080,
        Some("whatsapp"),
    ));
    assert!(!should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        true,
        false,
        None,
        443,
        Some("whatsapp"),
    ));
    assert!(!should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        true,
        None,
        443,
        Some("whatsapp"),
    ));
    assert!(!should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        false,
        None,
        443,
        Some("youtube"),
    ));
    assert!(!should_bypass_desync_for_whatsapp_chat(
        &non_wa_binary,
        false,
        false,
        None,
        443,
        None,
    ));
    let ed_payload = b"ED\x00\x01\x00\x00\x04edge".to_vec();
    assert!(should_bypass_desync_for_whatsapp_chat(
        &ed_payload,
        false,
        false,
        None,
        12345,
        None,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    // End-to-end check on ephemeral port using ED header without domain cache.
    let payload = ed_payload;
    let expected = payload.clone();
    let (_up_tx, up_rx) = mpsc::channel(4);
    let (down_tx, mut down_rx) = mpsc::channel(4);
    let (tel_tx, mut tel_rx) = mpsc::channel(4);
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Ttl3DisorderOob,
        tcp_mss: Some(88),
        fake_ttl: 3,
        ..LocalCompatProfile::default()
    };

    let client = continue_local_compat_tcp_with_initial(InitialCompatArgs {
        node: NodeConfig {
            kind: NodeKind::LocalCompat(compat.clone()),
            ..NodeConfig::direct_default()
        },
        compat,
        eff_family: IpFamily::V4,
        dst_sa: addr,
        app_pkg: Some("com.whatsapp".into()),
        domain_rule_id: None,
        resolved_domain: None,
        prefer_direct: false,
        quality: QualityProfile::Voice,
        attempt_timeout: Duration::from_secs(1),
        started: Instant::now(),
        pre_up_bytes: payload.len() as u64,
        client_done: false,
        initial: payload,
        extra_roots: Vec::new(),
        protector: Arc::new(NoopProtector),
        desync_cache: Arc::default(),
        tg_ws_cache: Arc::default(),
        gfe_cache: Arc::default(),
        to_upstream_rx: up_rx,
        from_upstream_tx: down_tx,
        wake: Arc::default(),
        tel_tx,
        sid: 1,
        ngen: 1,
        pver: 1,
    });
    let server = async {
        let (mut stream, _) = listener.accept().await?;
        let mut got = vec![0u8; expected.len()];
        stream.read_exact(&mut got).await?;
        assert_eq!(got, expected);
        stream.write_all(b"OK_RAW").await?;
        stream.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    let ((), srv_res) = tokio::join!(client, server);
    srv_res?;
    let reply = down_rx.recv().await.ok_or("expected server reply")?;
    assert_eq!(&reply, b"OK_RAW");
    let mut saw_direct = false;
    while let Ok(msg) = tel_rx.try_recv() {
        if let TelemetryMsg::ServiceHealthUpdate { strategy_name, .. } = msg {
            assert_eq!(strategy_name.as_deref(), Some("direct"));
            saw_direct = true;
        }
    }
    assert!(
        saw_direct,
        "expected com.whatsapp binary flow to bypass desync via direct path"
    );
    Ok(())
}

#[tokio::test]
async fn auto_mode_single_attempt_multi_write_non_tls_does_not_deadlock(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let part1 = b"GET /test HTTP/1.1\r\n".to_vec();
    let part2 = b"Host: example.com\r\n\r\n".to_vec();
    let mut expected = part1.clone();
    expected.extend_from_slice(&part2);

    let (up_tx, up_rx) = mpsc::channel(4);
    let (down_tx, mut down_rx) = mpsc::channel(4);
    let (tel_tx, _tel_rx) = mpsc::channel(4);
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Auto,
        http_host_mix: false,
        ..LocalCompatProfile::default()
    };

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut got = vec![0u8; expected.len()];
        stream.read_exact(&mut got).await?;
        assert_eq!(got, expected);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .await?;
        stream.shutdown().await?;
        Ok::<_, std::io::Error>(())
    });

    let client_task = tokio::spawn(continue_local_compat_tcp_with_initial(InitialCompatArgs {
        node: NodeConfig {
            kind: NodeKind::LocalCompat(compat.clone()),
            ..NodeConfig::direct_default()
        },
        compat,
        eff_family: IpFamily::V4,
        dst_sa: addr,
        app_pkg: None,
        domain_rule_id: None,
        resolved_domain: None,
        prefer_direct: false,
        quality: QualityProfile::Default,
        attempt_timeout: Duration::from_secs(2),
        started: Instant::now(),
        pre_up_bytes: part1.len() as u64,
        client_done: false,
        initial: part1,
        extra_roots: Vec::new(),
        protector: Arc::new(NoopProtector),
        desync_cache: Arc::default(),
        tg_ws_cache: Arc::default(),
        gfe_cache: Arc::default(),
        to_upstream_rx: up_rx,
        from_upstream_tx: down_tx,
        wake: Arc::default(),
        tel_tx,
        sid: 1,
        ngen: 1,
        pver: 1,
    }));

    tokio::time::sleep(Duration::from_millis(80)).await;
    up_tx.send(part2).await?;
    up_tx.send(Vec::new()).await?;

    let started = Instant::now();
    let mut resp = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv()).await? {
        if chunk.is_empty() {
            break;
        }
        resp.extend_from_slice(&chunk);
    }
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "should respond immediately without waiting for 1400ms read timeout"
    );
    assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
    client_task.await?;
    server.await??;
    Ok(())
}

#[tokio::test]
async fn virtual_tun_dns_non53_port_returns_instant_tcp_rst_without_block_count(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tun_io::create_channel_tun_pair;
    use smoltcp::wire::{IpAddress, Ipv4Packet, Ipv6Packet, TcpControl, TcpPacket, TcpRepr};

    struct DummyOwner;
    impl OwnerResolver for DummyOwner {
        fn resolve_owner(
            &self,
            _proto: TransportProto,
            _src: SocketAddr,
            _dst: SocketAddr,
        ) -> AppOwner {
            AppOwner::Unknown
        }
    }
    let (engine_tun, client_tun) = create_channel_tun_pair(32);
    let cfg = BootfiSessionConfig {
        tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        tun_dns_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        tun_dns_ipv6: Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2))),
        ..BootfiSessionConfig::default()
    };
    let handle = BootfiSession::start_with_system_clock(
        cfg,
        TunHandle::Channel(engine_tun),
        Arc::new(NoopProtector),
        Arc::new(DummyOwner),
        Arc::new(NoopEventSink),
    );

    // IPv4 TCP SYN -> 198.18.0.2:853 (Android netd Private DNS probe)
    let syn_repr = TcpRepr {
        src_port: 44444,
        dst_port: 853,
        control: TcpControl::Syn,
        seq_number: smoltcp::wire::TcpSeqNumber(100),
        ack_number: None,
        window_len: 65_535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let mut syn_v4 = vec![0u8; 40];
    let src_v4 = Ipv4Addr::new(198, 18, 0, 1);
    let dst_v4 = Ipv4Addr::new(198, 18, 0, 2);
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut syn_v4);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
        ip.set_src_addr(src_v4);
        ip.set_dst_addr(dst_v4);
        ip.fill_checksum();
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut syn_v4[20..]);
        syn_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_v4),
            &IpAddress::Ipv4(dst_v4),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        tcp.fill_checksum(&IpAddress::Ipv4(src_v4), &IpAddress::Ipv4(dst_v4));
    }
    client_tun.send(syn_v4).await?;
    let rst_v4 = tokio::time::timeout(Duration::from_secs(1), client_tun.recv())
        .await?
        .ok_or("expected instant IPv4 TCP RST")?;
    let p4 = parse_ip_packet(&rst_v4).ok_or("invalid IPv4 RST packet")?;
    assert!(p4.tcp.is_some_and(|t| t.rst));
    assert_eq!(p4.src_ip, IpAddr::V4(dst_v4));
    assert_eq!(p4.src_port, 853);

    // IPv6 TCP SYN -> [fd00:b007::2]:853
    let mut syn_v6 = vec![0u8; 60];
    let src_v6 = Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1);
    let dst_v6 = Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2);
    {
        let mut ip6 = Ipv6Packet::new_unchecked(&mut syn_v6);
        ip6.set_version(6);
        ip6.set_payload_len(20);
        ip6.set_next_header(smoltcp::wire::IpProtocol::Tcp);
        ip6.set_hop_limit(64);
        ip6.set_src_addr(src_v6);
        ip6.set_dst_addr(dst_v6);
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut syn_v6[40..]);
        syn_repr.emit(
            &mut tcp,
            &IpAddress::Ipv6(src_v6),
            &IpAddress::Ipv6(dst_v6),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        tcp.fill_checksum(&IpAddress::Ipv6(src_v6), &IpAddress::Ipv6(dst_v6));
    }
    client_tun.send(syn_v6).await?;
    let rst_v6 = tokio::time::timeout(Duration::from_secs(1), client_tun.recv())
        .await?
        .ok_or("expected instant IPv6 TCP RST")?;
    let p6 = parse_ip_packet(&rst_v6).ok_or("invalid IPv6 RST packet")?;
    assert!(p6.tcp.is_some_and(|t| t.rst));
    assert_eq!(p6.src_ip, IpAddr::V6(dst_v6));
    assert_eq!(p6.src_port, 853);

    let snap = handle.status().await?;
    assert_eq!(snap.blocked_flows, 0);
    handle.stop(Duration::from_secs(2)).await;
    Ok(())
}

#[tokio::test]
async fn connectivity_check_204_http_probe_bypasses_http_host_mix_and_oob(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let req = b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n".to_vec();
    let expected = req.clone();
    let (_up_tx, up_rx) = mpsc::channel(4);
    let (down_tx, mut down_rx) = mpsc::channel(4);
    let (tel_tx, _tel_rx) = mpsc::channel(4);
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Oob,
        http_host_mix: true,
        ..LocalCompatProfile::default()
    };

    let client = continue_local_compat_tcp_with_initial(InitialCompatArgs {
        node: NodeConfig {
            kind: NodeKind::LocalCompat(compat.clone()),
            ..NodeConfig::direct_default()
        },
        compat,
        eff_family: IpFamily::V4,
        dst_sa: addr,
        app_pkg: None,
        domain_rule_id: None,
        resolved_domain: None,
        prefer_direct: false,
        quality: QualityProfile::Default,
        attempt_timeout: Duration::from_secs(2),
        started: Instant::now(),
        pre_up_bytes: req.len() as u64,
        client_done: false,
        initial: req,
        extra_roots: Vec::new(),
        protector: Arc::new(NoopProtector),
        desync_cache: Arc::default(),
        tg_ws_cache: Arc::default(),
        gfe_cache: Arc::default(),
        to_upstream_rx: up_rx,
        from_upstream_tx: down_tx,
        wake: Arc::default(),
        tel_tx,
        sid: 1,
        ngen: 1,
        pver: 1,
    });
    let server = async {
        let (mut stream, _) = listener.accept().await?;
        let mut got = vec![0u8; expected.len()];
        stream.read_exact(&mut got).await?;
        assert_eq!(got, expected);
        stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
        stream.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    let ((), srv_res) = tokio::join!(client, server);
    srv_res?;
    let resp = down_rx.recv().await.ok_or("expected 204 response")?;
    assert!(resp.starts_with(b"HTTP/1.1 204 No Content"));
    Ok(())
}
