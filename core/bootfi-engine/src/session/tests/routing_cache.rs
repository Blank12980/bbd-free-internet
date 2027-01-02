use crate::ip_parse::{
    build_icmp_port_unreachable, parse_ip_packet, try_build_ipv4_udp_packet,
    try_build_ipv6_udp_packet,
};
use bootfi_model::{
    AppOwner, DnsBackupEndpoint, DnsConfig, DnsFallbackMode, DomainDnsPolicy, DomainRouteAction,
    IpFamily, LocalCompatProfile, NodeConfig, NodeKind, ProfileConfig, QualityProfile,
    RulePrecedenceMode, SecretBundle, TcpDesyncMode,
};
use bootfi_transport::{SharedProtector, TransportError};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::super::caches::*;
use super::super::dns_plan::*;
use super::super::dns_resolve_node::*;
use super::super::health_and_policy::*;
use super::super::tcp_compat_flow::*;
use super::super::tcp_compat_tg_wa::InitialCompatArgs;
use super::super::types::*;

use crate::ip_parse::{build_ipv4_udp_packet, build_ipv6_udp_packet};
use bootfi_transport::{build_dns_query, NoopProtector};
use std::net::{SocketAddrV4, SocketAddrV6};
use tokio::net::TcpListener;

#[test]
fn split_dns_plan_and_precedence_respect_app_rules_first_vs_domain_profiles() {
    use bootfi_model::{
        AppRule, AppRuleKind, DomainProfileConfig, DomainServiceRule, WssRelayConfig,
    };
    let mut profile = ProfileConfig::default();
    let direct = NodeConfig {
        id: "direct".to_string(),
        name: "Direct".to_string(),
        enabled: true,
        priority: 100,
        kind: NodeKind::Direct,
    };
    profile.nodes.push(direct.clone());
    profile.nodes.push(NodeConfig {
        id: "relay1".to_string(),
        name: "Relay".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WssRelay(WssRelayConfig {
            url: "wss://relay.example.com/tunnel".to_string(),
            backup_urls: Vec::new(),
            auth_token_ref: None,
            sni_override: None,
            allow_ipv6: false,
            desync_mode: TcpDesyncMode::Auto,
        }),
    });
    profile.domain_profiles.push(DomainProfileConfig {
        id: "pack_ai".to_string(),
        name: "AI".to_string(),
        description: String::new(),
        enabled: true,
        builtin: true,
        strategy_chain: Vec::new(),
        rules: vec![DomainServiceRule {
            id: "chatgpt".to_string(),
            label: "ChatGPT".to_string(),
            enabled: true,
            domains: vec!["chatgpt.com".to_string()],
            cidrs: vec![],
            action: DomainRouteAction::DpiDesync {
                mode: TcpDesyncMode::RawSplit,
            },
            dns_policy: DomainDnsPolicy::CustomDoh {
                url: "https://dns.quad9.net/dns-query".to_string(),
                bootstrap_ips: vec!["9.9.9.9".to_string()],
            },
            block_quic_443: false,
            udp_voice_compat: false,
            telegram_ws_bridge: false,
            probes: Vec::new(),
            resolved_binding: None,
            resolved_by_host: Default::default(),
        }],
    });
    profile.app_rules.insert(
        "com.manual.app".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: Some(DnsConfig::PlainUdp {
                servers: vec!["8.8.8.8".to_string()],
            }),
        },
    );

    let manual_owner = AppOwner::Known {
        uid: 1001,
        package_name: "com.manual.app".to_string(),
    };
    let other_owner = AppOwner::Known {
        uid: 1002,
        package_name: "com.browser.app".to_string(),
    };
    let dns_dst = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));

    // 1. Other app gets CustomDoh plan for chatgpt.com
    let (_, plan_browser) =
        resolve_dns_plan_for_owner_parts(&profile, &other_owner, "chatgpt.com", dns_dst, &direct);
    assert!(matches!(
        plan_browser,
        DnsOverridePlan::ExplicitDns(ref cfg)
            if matches!(cfg.as_ref(), DnsConfig::DoH { url, .. } if url == "https://dns.quad9.net/dns-query")
    ));

    // 2. Default AppRulesFirst: manual app uses its explicit dns_override instead of domain pack
    let (_, plan_manual) =
        resolve_dns_plan_for_owner_parts(&profile, &manual_owner, "chatgpt.com", dns_dst, &direct);
    assert!(matches!(
        plan_manual,
        DnsOverridePlan::ExplicitDns(ref cfg)
            if matches!(cfg.as_ref(), DnsConfig::PlainUdp { .. })
    ));

    // 3. Switching to DomainProfilesFirst makes chatgpt.com CustomDoh win over app rule
    profile.rule_precedence = RulePrecedenceMode::DomainProfilesFirst;
    let (_, plan_flipped) =
        resolve_dns_plan_for_owner_parts(&profile, &manual_owner, "chatgpt.com", dns_dst, &direct);
    assert!(matches!(
        plan_flipped,
        DnsOverridePlan::ExplicitDns(ref cfg)
            if matches!(cfg.as_ref(), DnsConfig::DoH { url, .. } if url == "https://dns.quad9.net/dns-query")
    ));
}

#[test]
fn http_host_extractor_and_domain_ip_cache_work() {
    let req = b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n";
    assert_eq!(
        extract_http_host_header(req).as_deref(),
        Some("api.openai.com")
    );
    let not_http = b"\x16\x03\x01\x00\x50hello";
    assert_eq!(extract_http_host_header(not_http), None);

    // Minimal valid DNS response with A record 104.18.32.47 for example.com (ID=1, 1Q, 1A)
    let mut resp = Vec::new();
    resp.extend_from_slice(&[
        0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    resp.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    resp.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04,
    ]);
    resp.extend_from_slice(&[104, 18, 32, 47]);

    let cache = DomainIpCache::default();
    cache.insert_answers("api.openai.com", &resp, 1_000);
    let ip = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 47));
    assert_eq!(cache.lookup(ip, 50_000).as_deref(), Some("api.openai.com"));
    cache.clear();
    assert_eq!(cache.lookup(ip, 50_000), None);
}

#[test]
fn icmp_port_unreachable_builds_valid_v4_and_v6_packets() {
    let udp_v4 = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 40001),
        SocketAddrV4::new(Ipv4Addr::new(142, 250, 74, 14), 443),
        &[0x43; 32],
    );
    let icmp_v4 = match build_icmp_port_unreachable(&udp_v4) {
        Some(p) => p,
        None => panic!("expected IPv4 ICMP Port Unreachable packet"),
    };
    assert_eq!(icmp_v4[0] >> 4, 4);
    assert_eq!(icmp_v4[9], 1);
    assert_eq!(&icmp_v4[12..16], &[142, 250, 74, 14]);
    assert_eq!(&icmp_v4[16..20], &[198, 18, 0, 1]);
    assert_eq!(icmp_v4[20], 3);
    assert_eq!(icmp_v4[21], 3);

    let udp_v6 = build_ipv6_udp_packet(
        SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1), 40002, 0, 0),
        SocketAddrV6::new(
            Ipv6Addr::new(0x2a00, 0x1450, 0x4010, 0, 0, 0, 0, 0x200e),
            443,
            0,
            0,
        ),
        &[0x43; 32],
    );
    let icmp_v6 = match build_icmp_port_unreachable(&udp_v6) {
        Some(p) => p,
        None => panic!("expected IPv6 ICMPv6 Port Unreachable packet"),
    };
    assert_eq!(icmp_v6[0] >> 4, 6);
    assert_eq!(icmp_v6[6], 58);
    assert_eq!(icmp_v6[40], 1);
    assert_eq!(icmp_v6[41], 4);
}

#[test]
fn udp_packet_builders_reject_oversized_and_preserve_limits() {
    let s4 = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53);
    let d4 = SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 40000);
    assert!(try_build_ipv4_udp_packet(s4, d4, &vec![0u8; 65_507]).is_some());
    assert!(try_build_ipv4_udp_packet(s4, d4, &vec![0u8; 65_508]).is_none());
    assert_eq!(
        build_ipv4_udp_packet(s4, d4, &vec![0u8; 70_000]).len(),
        65_535
    );

    let s6 = SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 2), 53, 0, 0);
    let d6 = SocketAddrV6::new(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1), 40000, 0, 0);
    assert!(try_build_ipv6_udp_packet(s6, d6, &vec![0u8; 65_527]).is_some());
    assert!(try_build_ipv6_udp_packet(s6, d6, &vec![0u8; 65_528]).is_none());
    assert_eq!(
        build_ipv6_udp_packet(s6, d6, &vec![0u8; 70_000]).len(),
        40 + 65_535
    );
}

#[test]
fn wg_dns_nat_retains_mapping_for_duplicate_replies_until_ttl() {
    let map: WgDnsNatMap = Arc::new(Mutex::new(HashMap::new()));
    let wg_client = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let orig_client = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1));
    let orig_dns = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));
    map.lock().insert(
        ("wg1".to_string(), wg_client, 51234),
        WgDnsNatEntry {
            node_id: "wg1".to_string(),
            target_dns_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            orig_dns_ip: orig_dns,
            orig_dns_port: 53,
            orig_client_ip: orig_client,
            created_ms: 1_000,
        },
    );

    let reply_from_wg = build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 51234),
        b"dns-resp-payload",
    );
    let parsed = match parse_ip_packet(&reply_from_wg) {
        Some(p) => p,
        None => panic!("expected parsed packet"),
    };

    // First and duplicate second reply both preserve orig_dns -> orig_client rewrite.
    let r1 = rewrite_wg_dns_reply_packet(&map, "wg1", 1_500, &parsed, &reply_from_wg);
    let r2 = rewrite_wg_dns_reply_packet(&map, "wg1", 2_000, &parsed, &reply_from_wg);
    assert!(r1.is_some());
    assert_eq!(r1, r2);
    // Spoofed node_id or source IP must be rejected.
    assert!(rewrite_wg_dns_reply_packet(&map, "wg2", 1_500, &parsed, &reply_from_wg).is_none());
    let rewritten = match r1 {
        Some(p) => p,
        None => panic!("expected rewritten packet"),
    };
    let rp = match parse_ip_packet(&rewritten) {
        Some(p) => p,
        None => panic!("expected parsed rewritten packet"),
    };
    assert_eq!(rp.src_ip, orig_dns);
    assert_eq!(rp.dst_ip, orig_client);

    // After TTL expiration, entry is evicted and unsolicited DNS reply returns None.
    assert!(rewrite_wg_dns_reply_packet(
        &map,
        "wg1",
        1_000 + WG_DNS_NAT_TTL_MS + 1,
        &parsed,
        &reply_from_wg
    )
    .is_none());
    assert!(map.lock().is_empty());
}

#[tokio::test]
async fn proxy_dns_cascades_across_dot_to_backup_and_socks5_balanced_blocks_sys_dns() {
    let prot: SharedProtector = Arc::new(NoopProtector);
    let doh_cache = DohWinnerCache::default();
    let epoch = AtomicU64::new(1);
    let query = match build_dns_query(0x7777, "example.org", 1) {
        Ok(q) => q,
        Err(e) => panic!("query build failed: {e}"),
    };

    // 1. BUG-006: SOCKS5 with remote_dns=false and empty bootstrap_ips in Balanced must NOT leak to system DNS.
    let s5_l = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let s5_addr = match s5_l.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("addr failed: {e}"),
    };
    let s5_node = NodeConfig {
        id: "s5".to_string(),
        name: "SOCKS5".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::Socks5(bootfi_model::Socks5Config {
            host: "127.0.0.1".to_string(),
            port: s5_addr.port(),
            username: None,
            password_ref: None,
            udp_associate: false,
            remote_dns: false,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    let balanced_doh = DnsConfig::DoH {
        url: "https://dns.quad9.net/dns-query".to_string(),
        bootstrap_ips: Vec::new(),
        fallback_mode: DnsFallbackMode::Balanced,
        backup_doh: Vec::new(),
        allow_plain_udp_fallback: true,
    };
    let empty_plugins = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let s5_out = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &s5_node,
        dns_cfg: &balanced_doh,
        query: &query,
        fallback_dns: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
        secrets: &SecretBundle::default(),
        timeout: Duration::from_millis(600),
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
    assert!(matches!(
        s5_out.result,
        Err(TransportError::InvalidConfig(_))
    ));

    // 2. BUG-005: HTTP CONNECT DoT node must try primary DoT, then backup DoH, then MaxAvailability TCP fallback.
    let http_l = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("http proxy bind failed: {e}"),
    };
    let http_addr = match http_l.local_addr() {
        Ok(a) => a,
        Err(e) => panic!("http proxy addr failed: {e}"),
    };
    let connect_targets = Arc::new(Mutex::new(Vec::<String>::new()));
    let connect_targets_srv = Arc::clone(&connect_targets);
    let q_clone = query.clone();
    let http_srv = tokio::spawn(async move {
        for idx in 0..3 {
            let Ok((mut s, _)) = http_l.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some(first_line) = req.lines().next() {
                connect_targets_srv.lock().push(first_line.to_string());
            }
            if idx < 2 {
                // Reject primary DoT and backup DoH with 502 so cascade advances cleanly.
                let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            } else {
                // Accept third attempt (MaxAvailability PlainUdp/TCP fallback) and return a DNS response.
                let _ = s
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let mut len_buf = [0u8; 2];
                if s.read_exact(&mut len_buf).await.is_ok() {
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut qbody = vec![0u8; qlen];
                    if s.read_exact(&mut qbody).await.is_ok() {
                        let mut resp = q_clone.clone();
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        let _ = s.write_all(&framed).await;
                    }
                }
            }
        }
    });

    let http_node = NodeConfig {
        id: "hp1".to_string(),
        name: "HTTP".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::HttpProxy(bootfi_model::HttpProxyConfig {
            host: "127.0.0.1".to_string(),
            port: http_addr.port(),
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    let dot_max_cfg = DnsConfig::DoT {
        host: "dot.primary.test".to_string(),
        port: 853,
        bootstrap_ips: Vec::new(),
        fallback_mode: DnsFallbackMode::MaxAvailability,
        backup_doh: vec![DnsBackupEndpoint {
            url: "https://backup.doh.test/dns-query".to_string(),
            bootstrap_ips: Vec::new(),
        }],
        allow_plain_udp_fallback: true,
    };
    let http_out = resolve_dns_over_node_checked(NodeDnsResolveArgs {
        node: &http_node,
        dns_cfg: &dot_max_cfg,
        query: &query,
        fallback_dns: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)), 53),
        secrets: &SecretBundle::default(),
        timeout: Duration::from_secs(2),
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
    assert!(http_out.result.is_ok());
    assert!(http_out.using_fallback);
    assert_eq!(http_out.transport, "plain_udp_fallback");
    assert_eq!(http_out.provider_label, "198.51.100.53");
    let seen = connect_targets.lock().clone();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].contains("dot.primary.test:853"));
    assert!(seen[1].contains("backup.doh.test:443"));
    assert!(seen[2].contains("198.51.100.53:53"));
    let _ = http_srv.await;
}

#[tokio::test]
async fn verified_plain_route_keeps_fallback_and_role_telemetry(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut hello = vec![22, 3, 1, 0, 64, 1, 0, 0, 60];
    hello.resize(69, 0);
    let original = hello.clone();
    let (_sender, rx) = mpsc::channel(4);
    let (tx, mut downstream) = mpsc::channel(4);
    let (events, mut messages) = mpsc::channel(4);
    let compat = LocalCompatProfile::default();
    let client = continue_local_compat_tcp_with_initial(InitialCompatArgs {
        node: NodeConfig {
            kind: NodeKind::LocalCompat(compat.clone()),
            ..NodeConfig::direct_default()
        },
        compat,
        eff_family: IpFamily::V4,
        dst_sa: addr,
        app_pkg: None,
        domain_rule_id: Some("youtube".into()),
        resolved_domain: None,
        prefer_direct: true,
        quality: QualityProfile::Video,
        attempt_timeout: Duration::from_secs(1),
        started: Instant::now(),
        pre_up_bytes: hello.len() as u64,
        client_done: false,
        initial: hello,
        extra_roots: Vec::new(),
        protector: Arc::new(NoopProtector),
        desync_cache: Arc::default(),
        tg_ws_cache: Arc::default(),
        gfe_cache: Arc::default(),
        to_upstream_rx: rx,
        from_upstream_tx: tx,
        wake: Arc::default(),
        tel_tx: events,
        sid: 1,
        ngen: 2,
        pver: 3,
    });
    let server = async {
        let (mut stream, _) = listener.accept().await?;
        let mut first = vec![0; original.len()];
        stream.read_exact(&mut first).await?;
        assert_eq!(first, original);
        drop(stream);
        let (mut reserve, _) = listener.accept().await?;
        let mut record = [0; 5];
        reserve.read_exact(&mut record).await?;
        assert_eq!(&record[..3], &[22, 3, 1]);
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let mut data = vec![0; len];
        reserve.read_exact(&mut data).await?;
        assert_eq!(data[0], 1);
        if len < 64 {
            reserve.read_exact(&mut record).await?;
            let mut rest = vec![0; 64 - len];
            reserve.read_exact(&mut rest).await?;
            data.extend(rest);
        }
        assert_eq!(data, original[5..]);
        reserve.write_all(b"response").await?;
        reserve.shutdown().await?;
        Ok::<_, std::io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        let ((), result) = tokio::join!(client, server);
        result
    })
    .await??;
    assert_eq!(downstream.recv().await, Some(b"response".to_vec()));
    assert!(matches!(
        messages.recv().await,
        Some(TelemetryMsg::ServiceHealthUpdate {
            epoch: (2, 3),
            service_category: "youtube",
            used_fallback: true,
            down_bytes: 8,
            ..
        })
    ));
    Ok(())
}

#[test]
fn udp_quality_uses_reply_timing_and_interarrival_variation() {
    let mut timing = UdpTiming::default();
    assert_eq!(timing.first_ms, None);
    for ms in [41, 61, 91, 111] {
        timing.observe(ms);
    }
    assert_eq!(timing.first_ms, Some(41));
    assert_eq!(timing.jitter(), 10);
}

#[test]
fn auto_attempt_plan_covers_wave2_and_plain_tls_fallback() {
    let from_zero = build_auto_attempt_plan(0, true, true);
    assert_eq!(from_zero.len(), 9);
    assert_eq!(from_zero.last(), Some(&(None, None)));
    assert!(from_zero
        .iter()
        .any(|(idx_opt, _)| idx_opt.is_some_and(|i| i >= 6)));

    let rotated = build_auto_attempt_plan(12, true, true);
    assert_eq!(rotated.len(), 9);
    assert_eq!(rotated[0].0, Some(12));
    assert_eq!(rotated.last(), Some(&(None, None)));

    let non_tls = build_auto_attempt_plan(0, false, true);
    assert_eq!(non_tls.len(), 9);
    assert!(non_tls
        .iter()
        .all(|(idx_opt, strat)| idx_opt.is_some() && strat.is_some()));
}
