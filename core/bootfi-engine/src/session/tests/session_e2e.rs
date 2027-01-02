use crate::ip_parse::parse_ip_packet;
use crate::tun_io::TunHandle;
use bootfi_model::{
    AppOwner, DnsBackupEndpoint, DnsConfig, DnsFallbackMode, DomainDnsPolicy, DomainRouteAction,
    NetworkState, NodeConfig, ProfileConfig, SecretBundle, TransportProto,
};
use bootfi_transport::TransportError;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::super::caches::*;
use super::super::dns_plan::*;
use super::super::dns_resolve_node::*;
use super::super::health_and_policy::*;
use super::super::types::*;

use bootfi_transport::{build_dns_query, NoopProtector};
use tokio::net::TcpListener;

#[tokio::test]
async fn notify_network_change_identical_state_preserves_live_tcp_flow(
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tun_io::create_channel_tun_pair;
    use smoltcp::wire::{IpAddress, Ipv4Packet, TcpControl, TcpPacket, TcpRepr};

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
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_port = listener.local_addr()?.port();
    let echo_srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await?;
        if n > 0 {
            s.write_all(&buf[..n]).await?;
        }
        s.shutdown().await?;
        Ok::<_, std::io::Error>(())
    });

    let (engine_tun, client_tun) = create_channel_tun_pair(64);
    let mapped_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    let mut connect_addr_map = HashMap::new();
    connect_addr_map.insert(mapped_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let net = NetworkState {
        generation: 5,
        ..NetworkState::default()
    };
    let cfg = BootfiSessionConfig {
        network: net.clone(),
        connect_addr_map,
        ..BootfiSessionConfig::default()
    };
    let handle = BootfiSession::start_with_system_clock(
        cfg,
        TunHandle::Channel(engine_tun),
        Arc::new(NoopProtector),
        Arc::new(KnownDirectOwner),
        Arc::new(NoopEventSink),
    );

    let src_ip = Ipv4Addr::new(10, 88, 0, 1);
    let dst_ip = Ipv4Addr::new(203, 0, 113, 55);
    let mut syn = vec![0u8; 40];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut syn);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(40);
        ip.set_hop_limit(64);
        ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
        ip.set_src_addr(src_ip);
        ip.set_dst_addr(dst_ip);
        ip.fill_checksum();
    }
    let syn_repr = TcpRepr {
        src_port: 50001,
        dst_port: target_port,
        control: TcpControl::Syn,
        seq_number: smoltcp::wire::TcpSeqNumber(1000),
        ack_number: None,
        window_len: 65_535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    {
        let mut tcp = TcpPacket::new_unchecked(&mut syn[20..]);
        syn_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));
    }
    client_tun.send(syn).await?;
    let syn_ack = tokio::time::timeout(Duration::from_secs(2), client_tun.recv())
        .await?
        .ok_or("expected SYN/ACK")?;
    let parsed_sa = parse_ip_packet(&syn_ack).ok_or("invalid SYN/ACK")?;
    let sa_tcp = parsed_sa.tcp.ok_or("missing TCP header")?;
    assert!(sa_tcp.syn && sa_tcp.ack);

    // Sending identical NetworkState must NOT abort the established flow!
    handle.notify_network_change(net).await?;
    let snap = handle.status().await?;
    assert_eq!(snap.active_flows, 1);

    // Send ACK + payload and expect echo back.
    let payload = b"KEEPALIVE";
    let mut ack_data = vec![0u8; 40 + payload.len()];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut ack_data);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len((40 + payload.len()) as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(smoltcp::wire::IpProtocol::Tcp);
        ip.set_src_addr(src_ip);
        ip.set_dst_addr(dst_ip);
        ip.fill_checksum();
    }
    let data_repr = TcpRepr {
        src_port: 50001,
        dst_port: target_port,
        control: TcpControl::None,
        seq_number: smoltcp::wire::TcpSeqNumber(1001),
        ack_number: Some(smoltcp::wire::TcpSeqNumber(
            sa_tcp.seq.wrapping_add(1) as i32
        )),
        window_len: 65_535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    {
        let mut tcp = TcpPacket::new_unchecked(&mut ack_data[20..]);
        data_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        tcp.fill_checksum(&IpAddress::Ipv4(src_ip), &IpAddress::Ipv4(dst_ip));
    }
    client_tun.send(ack_data).await?;

    let mut echoed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(pkt)) =
            tokio::time::timeout(Duration::from_millis(500), client_tun.recv()).await
        {
            if let Some(p) = parse_ip_packet(&pkt) {
                if p.tcp.is_some_and(|t| t.rst) {
                    panic!(
                        "live TCP flow was unexpectedly reset by identical notify_network_change"
                    );
                }
                if p.payload_offset < p.total_len
                    && &pkt[p.payload_offset..p.total_len] == b"KEEPALIVE"
                {
                    echoed = true;
                    break;
                }
            }
        }
    }
    assert!(
        echoed,
        "expected echoed payload after identical notify_network_change"
    );
    handle.stop(Duration::from_secs(2)).await;
    let _ = echo_srv.await;
    Ok(())
}

#[tokio::test]
async fn doh_backup_endpoints_race_in_parallel_when_primary_stalls(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::net::Ipv4Addr;

    async fn spawn_timed_stall_server(
        hit_time: Arc<Mutex<Option<Instant>>>,
        stall: bool,
    ) -> Result<(u16, tokio::task::JoinHandle<()>), TransportError> {
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let port = l.local_addr()?.port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    break;
                };
                let mut slot = hit_time.lock();
                if slot.is_none() {
                    *slot = Some(Instant::now());
                }
                drop(slot);
                tokio::spawn(async move {
                    if stall {
                        let mut buf = [0u8; 64];
                        let _ = s.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        drop(s);
                    }
                });
            }
        });
        Ok((port, h))
    }

    let p_hit = Arc::new(Mutex::new(None));
    let b1_hit = Arc::new(Mutex::new(None));
    let b2_hit = Arc::new(Mutex::new(None));
    let (p_port, p_task) = spawn_timed_stall_server(Arc::clone(&p_hit), true).await?;
    let (b1_port, b1_task) = spawn_timed_stall_server(Arc::clone(&b1_hit), true).await?;
    let (b2_port, b2_task) = spawn_timed_stall_server(Arc::clone(&b2_hit), false).await?;

    let query = build_dns_query(0x55aa, "parallel.test", 1)?;
    let dns_cfg = DnsConfig::DoH {
        url: format!("https://127.0.0.1:{p_port}/dns-query"),
        bootstrap_ips: vec!["127.0.0.1".to_string()],
        fallback_mode: DnsFallbackMode::Balanced,
        backup_doh: vec![
            DnsBackupEndpoint {
                url: format!("https://127.0.0.1:{b1_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
            },
            DnsBackupEndpoint {
                url: format!("https://127.0.0.1:{b2_port}/dns-query"),
                bootstrap_ips: vec!["127.0.0.1".to_string()],
            },
        ],
        allow_plain_udp_fallback: false,
    };
    let node = NodeConfig::direct_default();
    let started = Instant::now();
    let empty_plugins = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let _ = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &node,
        dns_cfg: &dns_cfg,
        query: &query,
        fallback_dns: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53),
        secrets: &SecretBundle::default(),
        timeout: Duration::from_millis(500),
        extra_roots: &[],
        net_gen: 1,
        policy_ver: 1,
        doh_cache: &DohWinnerCache::default(),
        doh_pool: None,
        pool_caches: &Arc::new(Mutex::new(HashMap::new())),
        plugin_registry: &empty_plugins,
        live_epoch: &AtomicU64::new(1),
        expected_epoch: 1,
        allow_ipv6: true,
        protector: Arc::new(NoopProtector),
    })
    .await;
    let elapsed = started.elapsed();
    let t1 = b1_hit
        .lock()
        .ok_or("expected backup #1 to be contacted after primary stalled")?;
    let t2 = b2_hit
        .lock()
        .ok_or("expected backup #2 to be contacted in parallel with backup #1")?;
    let delta = if t1 >= t2 { t1 - t2 } else { t2 - t1 };
    assert!(
        delta < Duration::from_millis(200),
        "expected backup DoH endpoints to start in parallel, got delta {delta:?}"
    );
    assert!(
        elapsed < Duration::from_millis(2800),
        "expected bounded parallel DoH failover, got {elapsed:?}"
    );

    // Verify DohWinnerCache 2-strike hysteresis & immediate eviction.
    let winner_cache = DohWinnerCache::default();
    let ep_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p_port);
    winner_cache.set(CachedDohEndpoint {
        net_gen: 1,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: 7,
        addr: ep_addr,
        host: "127.0.0.1".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
    assert!(
        winner_cache.get(1, 1, "local", 7).is_some(),
        "single transient failure must not evict cached DoH winner"
    );
    winner_cache.record_success(1, 1, "local", 7, ep_addr);
    winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
    assert!(winner_cache.get(1, 1, "local", 7).is_some());
    winner_cache.record_failure(1, 1, "local", 7, ep_addr, false);
    assert!(
        winner_cache.get(1, 1, "local", 7).is_none(),
        "two consecutive failures must evict cached DoH winner"
    );

    winner_cache.set(CachedDohEndpoint {
        net_gen: 1,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: 7,
        addr: ep_addr,
        host: "127.0.0.1".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    winner_cache.record_failure(1, 1, "local", 7, ep_addr, true);
    assert!(
        winner_cache.get(1, 1, "local", 7).is_none(),
        "immediate eviction (TlsCert/ConnectionRefused) must clear cached winner at once"
    );

    // Verify CleanDoh includes default encrypted backup DoH endpoints.
    let prof = ProfileConfig {
        dns: DnsConfig::PlainUdp {
            servers: vec!["1.1.1.1".to_string()],
        },
        domain_profiles: vec![bootfi_model::DomainProfileConfig {
            id: "pack_base".to_string(),
            name: "Base".to_string(),
            description: String::new(),
            enabled: true,
            builtin: true,
            strategy_chain: Vec::new(),
            rules: vec![bootfi_model::DomainServiceRule {
                id: "whatsapp".to_string(),
                label: "WhatsApp".to_string(),
                enabled: true,
                domains: vec!["whatsapp.com".to_string()],
                cidrs: Vec::new(),
                action: DomainRouteAction::Auto,
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: Vec::new(),
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        }],
        ..ProfileConfig::default()
    };
    let (_, plan) = resolve_dns_plan_for_owner_parts(
        &prof,
        &AppOwner::Known {
            uid: 1001,
            package_name: "com.whatsapp".to_string(),
        },
        "www.whatsapp.com",
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        &node,
    );
    match plan {
        DnsOverridePlan::ExplicitDns(cfg) => match cfg.as_ref() {
            DnsConfig::DoH { backup_doh, .. } => {
                assert_eq!(
                    backup_doh.len(),
                    bootfi_model::default_backup_doh_endpoints().len()
                );
                assert!(!backup_doh.is_empty());
            }
            other => panic!("expected DoH config for CleanDoh, got {other:?}"),
        },
        DnsOverridePlan::None => panic!("expected ExplicitDns for CleanDoh over PlainUdp"),
    }

    p_task.abort();
    b1_task.abort();
    b2_task.abort();
    Ok(())
}

#[test]
fn iter1_auto_plan_refills_eligible_non_tlsrec_and_promotes_inband_strategy() {
    let plan = build_auto_attempt_plan(8, true, false);
    assert!(plan.len() >= 8);
    assert_eq!(plan.last(), Some(&(None, None)));
    for (_, strat) in &plan {
        if let Some(s) = strat {
            assert!(!bootfi_transport::strategy_uses_tls_record_split(*s));
        }
    }

    let orch = crate::inband_orchestrator::InBandOrchestrator::new();
    let Some(active) = orch.record_failure(
        "video.example.com",
        crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
        crate::inband_orchestrator::InBandContext {
            protocol: bootfi_model::IrProtocolContext::Tls,
            ..Default::default()
        },
        1000,
    ) else {
        panic!("expected inband active strategy");
    };
    let Some(mapped) = bootfi_transport::parse_desync_strategy_name(&active.legacy_name) else {
        panic!(
            "nano legacy name must map to DesyncStrategy: {}",
            active.legacy_name
        );
    };

    let mut promoted = build_auto_attempt_plan(0, true, true);
    promote_inband_strategy(
        &mut promoted,
        &orch,
        "video.example.com",
        bootfi_model::IrProtocolContext::Tls,
        1500,
        false,
        true,
    );
    assert_eq!(promoted[0].1, Some(mapped));
    assert_eq!(promoted.len(), 9);
    assert_eq!(promoted.last(), Some(&(None, None)));

    let mut direct_promoted = build_auto_attempt_plan(0, true, true);
    direct_promoted.retain(|(_, s)| s.is_some());
    direct_promoted.insert(0, (None, None));
    promote_inband_strategy(
        &mut direct_promoted,
        &orch,
        "video.example.com",
        bootfi_model::IrProtocolContext::Tls,
        1500,
        true,
        true,
    );
    assert_eq!(direct_promoted[0].1, None);
    assert_eq!(direct_promoted[1].1, Some(mapped));
}

#[test]
fn iter1_quic_initial_sni_overrides_stale_shared_cdn_cache_entry() {
    // Pre-encrypted RFC 9001 QUIC v1 Initial packet carrying TLS ClientHello SNI "www.youtube.com".
    const PKT: [u8; 111] = [
        0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x40, 0x5d, 0x95, 0xab, 0x6c, 0x3a, 0xeb, 0xfb, 0x06, 0x87, 0xc2, 0x8d, 0xe2, 0xde,
        0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xe6, 0x71, 0x19, 0x95,
        0xf1, 0x35, 0x44, 0xf4, 0x4f, 0x15, 0xe3, 0x28, 0xca, 0xd5, 0xea, 0x5e, 0x45, 0xa6, 0x96,
        0x90, 0x2c, 0x24, 0x34, 0x53, 0x9c, 0xf9, 0x46, 0x19, 0x09, 0xde, 0xc9, 0x92, 0xdc, 0x02,
        0x44, 0x60, 0x18, 0xb6, 0x02, 0xce, 0xb1, 0x6d, 0x21, 0xb1, 0xd0, 0xcf, 0x59, 0x3a, 0xeb,
        0xe2, 0x34, 0xe2, 0x46, 0x4a, 0xf5, 0x33, 0xae, 0xb1, 0x6e, 0xcb, 0xed, 0x31, 0x32, 0x9a,
        0x4d, 0xd3, 0x0c, 0xf9, 0xb9, 0x08,
    ];

    let cache = DomainIpCache::default();
    let shared_gfe_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
    cache.insert_single(shared_gfe_ip, "www.google.com", 300, 1000);
    let resolved =
        resolve_flow_domain_for_policy(&cache, TransportProto::Udp, shared_gfe_ip, &PKT, 1001);
    assert_eq!(resolved.as_deref(), Some("www.youtube.com"));
    assert_eq!(
        cache.lookup(shared_gfe_ip, 1002).as_deref(),
        Some("www.youtube.com")
    );
}

#[test]
fn iter3_doh_winner_cache_isolates_distinct_dns_fingerprints() {
    let winner_cache = DohWinnerCache::default();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443);
    winner_cache.set(CachedDohEndpoint {
        net_gen: 1,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: 7,
        addr: addr_a,
        host: "one.one.one.one".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    winner_cache.set(CachedDohEndpoint {
        net_gen: 1,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: 9,
        addr: addr_b,
        host: "dns.quad9.net".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    assert!(winner_cache.get(1, 1, "local", 7).is_some());
    assert!(winner_cache.get(1, 1, "local", 9).is_some());

    winner_cache.record_failure(1, 1, "local", 7, addr_a, false);
    winner_cache.record_failure(1, 1, "local", 7, addr_a, false);
    assert!(winner_cache.get(1, 1, "local", 7).is_none());
    assert!(winner_cache.get(1, 1, "local", 9).is_some());

    winner_cache.set(CachedDohEndpoint {
        net_gen: 2,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: 11,
        addr: addr_a,
        host: "one.one.one.one".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    assert!(winner_cache.get(1, 1, "local", 9).is_none());
    assert!(winner_cache.get(2, 1, "local", 11).is_some());
}
