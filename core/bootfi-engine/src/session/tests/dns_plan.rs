use crate::netstack::TcpUserspaceStack;
use bootfi_model::{
    AppOwner, DnsBackupEndpoint, DnsConfig, DnsFallbackMode, EngineEvent, EventRingBuffer,
    NetworkState, NodeConfig, NodeKind, ProfileConfig, SecretBundle, TransportProto,
};
use bootfi_policy::{IngressStormSampler, RouteEngine};
use bootfi_transport::{
    build_dns_error_response, build_dns_nodata_response, dns_response_rcode, extract_dns_answers,
    DesyncStrategyCache, DnsCacheKey, IsolatedDnsCache, SharedProtector, TelegramWsFailCache,
    TransportError,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};

use super::super::caches::*;
use super::super::dns_plan::*;
use super::super::dns_resolve_node::*;
use super::super::health_and_policy::*;
use super::super::state::*;
use super::super::types::*;

use bootfi_transport::{build_dns_query, NoopProtector};
use std::sync::atomic::AtomicUsize;
use tokio::net::{TcpListener, UdpSocket};

#[test]
fn prefer_ipv4_nodata_response_sets_noerror_zero_answers() -> Result<(), TransportError> {
    let query = build_dns_query(0x4242, "www.youtube.com", 28)?;
    let resp = build_dns_nodata_response(&query)
        .ok_or_else(|| TransportError::Protocol("nodata build failed".to_string()))?;
    assert_eq!(dns_response_rcode(&resp), Some(0));
    let (ips, _) = extract_dns_answers(&resp)
        .ok_or_else(|| TransportError::Protocol("answer parse failed".to_string()))?;
    assert!(ips.is_empty());
    Ok(())
}

#[test]
fn t06_build_dns_attempt_plan_respects_strict_balanced_and_max_availability() {
    let fallback_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);
    let backups = vec![DnsBackupEndpoint {
        url: "https://127.0.0.1:9443/dns-query".to_string(),
        bootstrap_ips: vec!["127.0.0.1".to_string()],
    }];

    let strict_cfg = DnsConfig::DoH {
        url: "https://dns.quad9.net/dns-query".to_string(),
        bootstrap_ips: vec!["9.9.9.9".to_string()],
        fallback_mode: DnsFallbackMode::Strict,
        backup_doh: backups.clone(),
        allow_plain_udp_fallback: true,
    };
    let strict_plan = build_dns_attempt_plan(&strict_cfg, fallback_sa, true);
    assert_eq!(strict_plan.len(), 1);
    assert!(matches!(
        strict_plan[0],
        DnsPlanStep::DoH {
            is_backup: false,
            ..
        }
    ));

    let balanced_cfg = DnsConfig::DoH {
        url: "https://dns.quad9.net/dns-query".to_string(),
        bootstrap_ips: vec!["9.9.9.9".to_string()],
        fallback_mode: DnsFallbackMode::Balanced,
        backup_doh: backups.clone(),
        allow_plain_udp_fallback: true,
    };
    let balanced_plan = build_dns_attempt_plan(&balanced_cfg, fallback_sa, true);
    assert_eq!(balanced_plan.len(), 2);
    assert!(matches!(
        balanced_plan[1],
        DnsPlanStep::DoH {
            is_backup: true,
            ..
        }
    ));

    let max_no_plain = DnsConfig::DoH {
        url: "https://dns.quad9.net/dns-query".to_string(),
        bootstrap_ips: vec!["9.9.9.9".to_string()],
        fallback_mode: DnsFallbackMode::MaxAvailability,
        backup_doh: backups.clone(),
        allow_plain_udp_fallback: false,
    };
    assert_eq!(
        build_dns_attempt_plan(&max_no_plain, fallback_sa, true).len(),
        2
    );

    let max_with_plain = DnsConfig::DoH {
        url: "https://dns.quad9.net/dns-query".to_string(),
        bootstrap_ips: vec!["9.9.9.9".to_string()],
        fallback_mode: DnsFallbackMode::MaxAvailability,
        backup_doh: backups,
        allow_plain_udp_fallback: true,
    };
    let max_plan = build_dns_attempt_plan(&max_with_plain, fallback_sa, true);
    assert_eq!(max_plan.len(), 3);
    assert!(matches!(
        max_plan[2],
        DnsPlanStep::PlainUdp {
            is_backup: true,
            ..
        }
    ));
}

#[tokio::test]
async fn t06_independent_observers_verify_strict_balanced_and_stale_epoch_isolation(
) -> Result<(), TransportError> {
    async fn spawn_tcp_counter(
    ) -> Result<(u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>), TransportError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let h = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                hits_c.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        Ok((port, hits, h))
    }

    let (p_port, primary_hits, primary_task) = spawn_tcp_counter().await?;
    let (b_port, backup_hits, backup_task) = spawn_tcp_counter().await?;
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_sock.local_addr()?;
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits_c = Arc::clone(&udp_hits);
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            udp_hits_c.fetch_add(1, Ordering::SeqCst);
            if let Some(err_pkt) = build_dns_error_response(&buf[..n], 3) {
                let _ = udp_sock.send_to(&err_pkt, peer).await;
            }
        }
    });

    let node = NodeConfig::direct_default();
    let query = build_dns_query(0x3131, "example.org", 1)?;
    let secrets = SecretBundle::default();
    let doh_cache = DohWinnerCache::default();
    let epoch = AtomicU64::new(1);
    let prot: SharedProtector = Arc::new(NoopProtector);

    let strict_cfg = DnsConfig::DoH {
        url: format!("https://127.0.0.1:{p_port}/dns-query"),
        bootstrap_ips: vec!["127.0.0.1".to_string()],
        fallback_mode: DnsFallbackMode::Strict,
        backup_doh: vec![DnsBackupEndpoint {
            url: format!("https://127.0.0.1:{b_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
        }],
        allow_plain_udp_fallback: true,
    };
    let empty_plugins = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let out_strict = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &node,
        dns_cfg: &strict_cfg,
        query: &query,
        fallback_dns: udp_addr,
        secrets: &secrets,
        timeout: Duration::from_millis(400),
        extra_roots: &[],
        net_gen: 1,
        policy_ver: 1,
        doh_cache: &doh_cache,
        doh_pool: None,
        pool_caches: &Arc::new(Mutex::new(HashMap::new())),
        plugin_registry: &empty_plugins,
        live_epoch: &epoch,
        expected_epoch: 1,
        allow_ipv6: true,
        protector: Arc::clone(&prot),
    })
    .await;
    assert!(out_strict.result.is_err());
    assert!(primary_hits.load(Ordering::SeqCst) > 0);
    assert_eq!(backup_hits.load(Ordering::SeqCst), 0);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

    // Balanced mode hits backup observer, still ZERO hits to plain UDP.
    let bal_cfg = DnsConfig::DoH {
        url: format!("https://127.0.0.1:{p_port}/dns-query"),
        bootstrap_ips: vec!["127.0.0.1".to_string()],
        fallback_mode: DnsFallbackMode::Balanced,
        backup_doh: vec![DnsBackupEndpoint {
            url: format!("https://127.0.0.1:{b_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
        }],
        allow_plain_udp_fallback: true,
    };
    let _ = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &node,
        dns_cfg: &bal_cfg,
        query: &query,
        fallback_dns: udp_addr,
        secrets: &secrets,
        timeout: Duration::from_millis(400),
        extra_roots: &[],
        net_gen: 1,
        policy_ver: 2,
        doh_cache: &doh_cache,
        doh_pool: None,
        pool_caches: &Arc::new(Mutex::new(HashMap::new())),
        plugin_registry: &empty_plugins,
        live_epoch: &epoch,
        expected_epoch: 1,
        allow_ipv6: true,
        protector: Arc::clone(&prot),
    })
    .await;
    assert!(backup_hits.load(Ordering::SeqCst) > 0);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 0);

    // MaxAvailability + allow_plain_udp_fallback=true reaches plain UDP responder,
    // and stale epoch prevents writing to cache/status!
    let max_cfg = DnsConfig::DoH {
        url: format!("https://127.0.0.1:{p_port}/dns-query"),
        bootstrap_ips: vec!["127.0.0.1".to_string()],
        fallback_mode: DnsFallbackMode::MaxAvailability,
        backup_doh: vec![DnsBackupEndpoint {
            url: format!("https://127.0.0.1:{b_port}/dns-query"),
            bootstrap_ips: vec!["127.0.0.1".to_string()],
        }],
        allow_plain_udp_fallback: true,
    };
    let out_max = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &node,
        dns_cfg: &max_cfg,
        query: &query,
        fallback_dns: udp_addr,
        secrets: &secrets,
        timeout: Duration::from_millis(400),
        extra_roots: &[],
        net_gen: 1,
        policy_ver: 3,
        doh_cache: &doh_cache,
        doh_pool: None,
        pool_caches: &Arc::new(Mutex::new(HashMap::new())),
        plugin_registry: &empty_plugins,
        live_epoch: &epoch,
        expected_epoch: 1,
        allow_ipv6: true,
        protector: Arc::clone(&prot),
    })
    .await;
    assert!(out_max.result.is_ok());
    assert!(out_max.using_fallback);
    assert_eq!(udp_hits.load(Ordering::SeqCst), 1);

    // Simulate epoch change before finalize_dns_reply -> status & cache must NOT be polluted.
    epoch.store(2, Ordering::Release);
    let cache = IsolatedDnsCache::default();
    let status_slot = Mutex::new(None);
    let key = DnsCacheKey::for_node_and_dns(
        1,
        3,
        "local",
        max_cfg.config_fingerprint(),
        "example.org",
        1,
    );
    let _ = finalize_dns_reply(FinalizeDnsReplyArgs {
        query: &query,
        qname: "example.org",
        outcome: out_max,
        cache_key: key.clone(),
        cache: &cache,
        domain_ip_cache: &DomainIpCache::default(),
        status_slot: &status_slot,
        live_epoch: &epoch,
        expected_epoch: 1,
        policy_version: 3,
        block_rebinding: true,
        now_ms: 5_000,
    });
    assert!(cache.is_empty());
    assert!(status_slot.lock().is_none());

    // DohWinnerCache is partitioned by policy_version and dns_fingerprint.
    doh_cache.set(CachedDohEndpoint {
        net_gen: 1,
        policy_ver: 1,
        node_id: "local".to_string(),
        dns_fingerprint: strict_cfg.config_fingerprint(),
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p_port),
        host: "127.0.0.1".to_string(),
        path: "/dns-query".to_string(),
        use_desync: false,
        is_backup: false,
        consecutive_failures: 0,
    });
    assert!(doh_cache
        .get(1, 1, "local", strict_cfg.config_fingerprint())
        .is_some());
    assert!(doh_cache
        .get(1, 2, "local", strict_cfg.config_fingerprint())
        .is_none());
    assert!(doh_cache
        .get(1, 1, "local", max_cfg.config_fingerprint())
        .is_none());

    // Strict TlsCert failure aborts without touching cache or plain fallback.
    let tls_fail_outcome = DnsResolutionOutcome {
        result: Err(TransportError::TlsCert("untrusted_cert".to_string())),
        transport: "doh",
        provider_label: "dns.quad9.net".to_string(),
        using_fallback: false,
        fallback_reason: Some("tls_cert_error".to_string()),
    };
    let _ = finalize_dns_reply(FinalizeDnsReplyArgs {
        query: &query,
        qname: "example.org",
        outcome: tls_fail_outcome,
        cache_key: key,
        cache: &cache,
        domain_ip_cache: &DomainIpCache::default(),
        status_slot: &status_slot,
        live_epoch: &epoch,
        expected_epoch: 2,
        policy_version: 4,
        block_rebinding: true,
        now_ms: 6_000,
    });
    let st = status_slot.lock().clone();
    assert_eq!(
        st.and_then(|s| s.last_error_code),
        Some("tls_cert_error".to_string())
    );

    primary_task.abort();
    backup_task.abort();
    udp_task.abort();
    Ok(())
}

#[test]
fn t14_t15_queue_drop_accounting_and_path_share_metrics() {
    struct TestOwner;
    impl OwnerResolver for TestOwner {
        fn resolve_owner(
            &self,
            _proto: TransportProto,
            _src: SocketAddr,
            _dst: SocketAddr,
        ) -> AppOwner {
            AppOwner::Unknown
        }
    }
    struct TestEventSink;
    impl EventSink for TestEventSink {
        fn on_event(&self, _event: EngineEvent) {}
    }
    let (tx, rx) = mpsc::channel::<Vec<u8>>(1);
    let (tel_tx, _tel_rx) = mpsc::channel::<TelemetryMsg>(4);
    let clock = Arc::new(bootfi_policy::SystemClock);
    let net = NetworkState::default();
    let profile = ProfileConfig {
        nodes: vec![
            NodeConfig {
                id: "direct".to_string(),
                name: "Direct".to_string(),
                enabled: true,
                priority: 100,
                kind: NodeKind::Direct,
            },
            NodeConfig {
                id: "wg1".to_string(),
                name: "WG1".to_string(),
                enabled: true,
                priority: 10,
                kind: NodeKind::WireGuard(bootfi_model::WireGuardConfig {
                    endpoint_host: "203.0.113.10".to_string(),
                    endpoint_port: 51820,
                    local_ipv4: Some("10.0.0.2/32".to_string()),
                    local_ipv6: None,
                    peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                    private_key_ref: "wg1_priv".to_string(),
                    preshared_key_ref: None,
                    allowed_ips: vec!["0.0.0.0/0".to_string()],
                    keepalive_secs: Some(25),
                    mtu: 1280,
                    obfuscation: None,
                }),
            },
        ],
        ..ProfileConfig::default()
    };
    let mut st = SessionState {
        session_id: 1,
        own_package_name: "org.bootfi.android".to_string(),
        profile: Arc::new(profile.clone()),
        network: net.clone(),
        secrets: SecretBundle::default(),
        tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        tun_dns_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
        tun_dns_ipv6: None,
        direct_dns_server: None,
        wg_dns_server: None,
        max_flows: 16,
        connect_timeout: Duration::from_secs(2),
        tls_extra_roots_pem: Vec::new(),
        connect_addr_map: HashMap::new(),
        policy_version: 1,
        live_context_epoch: Arc::new(AtomicU64::new(1)),
        route_engine: RouteEngine::new(1, 1, 1, &profile.nodes),
        netstack: TcpUserspaceStack::new(1420, 16, 65536, 0),
        netstack_wake: Arc::new(Notify::new()),
        tcp_flow_meta: HashMap::new(),
        wg_tunnels: HashMap::new(),
        next_wg_tunnel_id: 1,
        wg_flows: HashMap::new(),
        wg_dns_nat: Arc::new(Mutex::new(HashMap::new())),
        udp_nat: HashMap::new(),
        next_udp_nat_id: 1,
        dns_cache: Arc::new(IsolatedDnsCache::default()),
        dns_inflight_refresh: Arc::new(Mutex::new(std::collections::HashSet::new())),
        doh_cache: Arc::new(DohWinnerCache::default()),
        doh_pool: Arc::new(bootfi_transport::DohConnectionPool::new()),
        domain_ip_cache: Arc::new(DomainIpCache::default()),
        dns_status: Arc::new(Mutex::new(None)),
        desync_cache: Arc::new(DesyncStrategyCache::default()),
        inband_orchestrator: Arc::new(crate::inband_orchestrator::InBandOrchestrator::new()),
        pcap_ring: Arc::new(crate::pcap_ring::PcapRingBuffer::default()),
        site_tracker: Arc::new(crate::session::SiteActivityTracker::new()),
        tg_ws_cache: Arc::new(TelegramWsFailCache::default()),
        gfe_cache: Arc::new(RuntimeVipFailover::default()),
        proxy_pool_caches: Arc::new(Mutex::new(HashMap::new())),
        plugin_registry: Arc::new(bootfi_plugin_host::PluginRegistry::new()),
        plugin_attachments: Arc::new(parking_lot::RwLock::new(Vec::new())),
        plugin_event_tx: tokio::sync::mpsc::channel(4).0,
        policy_hook_cache: HashMap::new(),
        next_stream_flow_id: Arc::new(AtomicU64::new(1)),
        dns_tasks: tokio::task::JoinSet::new(),
        storm_sampler: IngressStormSampler::new(),
        events: EventRingBuffer::new(16),
        blocked_flows: 0,
        total_up_bytes: 0,
        total_down_bytes: 0,
        direct_up_bytes: 0,
        direct_down_bytes: 0,
        local_compat_up_bytes: 0,
        local_compat_down_bytes: 0,
        tunnel_up_bytes: 0,
        tunnel_down_bytes: 0,
        direct_established_flows: 0,
        local_compat_established_flows: 0,
        tunnel_established_flows: 0,
        cancelled_flows: 0,
        queue_drop_full: 0,
        queue_drop_closed: 0,
        tun_handle: Arc::new(crate::TunHandle::Channel(
            crate::tun_io::create_channel_tun_pair(16).0,
        )),
        power_state: RuntimePowerState::default(),
        dns_failed_flows: Arc::new(AtomicU64::new(0)),
        service_health: BTreeMap::new(),
        last_health_event_ms: BTreeMap::new(),
        recovery_events_remaining: BTreeMap::new(),
        protector: Arc::new(bootfi_transport::NoopProtector),
        owner_resolver: Arc::new(TestOwner),
        event_sink: Arc::new(TestEventSink),
        clock,
        telemetry_tx: tel_tx,
        tun_out_tx: tx,
    };

    assert!(!st.is_remote_tunnel("direct"));
    assert!(st.is_remote_tunnel("wg1"));

    assert!(st.try_send_tun_out(vec![1, 2, 3]));
    assert!(!st.try_send_tun_out(vec![4, 5, 6]));
    assert_eq!(st.queue_drop_full, 1);
    assert_eq!(st.queue_drop_closed, 0);

    drop(rx);
    assert!(!st.try_send_tun_out(vec![7, 8, 9]));
    assert_eq!(st.queue_drop_closed, 1);

    let snap = st.snapshot();
    assert_eq!(snap.queue_drop_full, 1);
    assert_eq!(snap.queue_drop_closed, 1);
    assert_eq!(snap.total_up_bytes, 0);
    assert_eq!(snap.total_down_bytes, 0);
}

#[test]
fn routing_hints_do_not_invalidate_live_flows_but_policy_changes_do() {
    let mut old = ProfileConfig::default();
    old.nodes.push(NodeConfig {
        id: "local".to_string(),
        name: "Local".to_string(),
        enabled: true,
        priority: 0,
        kind: NodeKind::LocalCompat(Default::default()),
    });
    let mut new = old.clone();
    if let Some(NodeConfig {
        kind: NodeKind::LocalCompat(c),
        ..
    }) = new.nodes.last_mut()
    {
        c.preferred_addresses
            .insert("test.example".into(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
    assert_ne!(old, new);
    assert!(only_tuning_changed(&old, &new));
    new.allow_ipv6 = !old.allow_ipv6;
    assert!(!only_tuning_changed(&old, &new));
    new.allow_ipv6 = old.allow_ipv6;
    new.revision += 1;
    assert!(!only_tuning_changed(&old, &new));
    new.revision = old.revision;
    if let Some(NodeConfig {
        kind: NodeKind::LocalCompat(c),
        ..
    }) = new.nodes.last_mut()
    {
        c.telegram_cf_proxy_enabled = !c.telegram_cf_proxy_enabled;
    }
    assert!(!only_tuning_changed(&old, &new));
}
