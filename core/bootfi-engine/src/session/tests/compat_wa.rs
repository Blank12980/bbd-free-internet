use bootfi_model::{
    FailureClass, IpFamily, LocalCompatProfile, NodeConfig, NodeKind, QualityProfile,
    ServiceRuntimeHealth, TcpDesyncMode,
};
use bootfi_transport::{
    is_google_gfe_eligible_host, is_whatsapp_mmx_eligible_host, SharedProtector,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::super::health_and_policy::*;
use super::super::tcp_compat_flow::*;
use super::super::tcp_compat_tg_wa::InitialCompatArgs;
use super::super::types::*;

use bootfi_transport::NoopProtector;
use tokio::net::TcpListener;

#[tokio::test]
async fn gfe_fallback_connects_to_cached_ip_for_youtubei_and_skips_non_gfe_hosts(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let blocked_vip_ip = IpAddr::V4(Ipv4Addr::new(172, 217, 114, 4));
    let public_gfe_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147));
    let gfe_cache = RuntimeVipFailover::default();
    let prot: SharedProtector = Arc::new(bootfi_transport::NoopProtector);

    // Private loopback IPs must never be recorded as production GFE candidates; public GFE IP is cached per /20.
    gfe_cache
        .gfe
        .record_working_ip(1, blocked_vip_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(gfe_cache.gfe.cached_ip(1, blocked_vip_ip), None);
    gfe_cache
        .gfe
        .record_working_ip(1, blocked_vip_ip, public_gfe_ip);
    assert_eq!(
        gfe_cache.gfe.cached_ip(1, blocked_vip_ip),
        Some(public_gfe_ip)
    );

    assert!(!is_google_gfe_eligible_host(
        "rr1---sn-test.googlevideo.com"
    ));
    assert!(!is_google_gfe_eligible_host("example.com"));
    assert!(is_google_gfe_eligible_host("youtubei.googleapis.com"));

    // Unreachable port + non-GFE hosts (`googlevideo.com` / `example.com`) fail without GFE lookup.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);
    let closed_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), closed_port);
    for host in ["rr1---sn-test.googlevideo.com", "example.com"] {
        let res = connect_tcp_with_fallbacks_inner(
            TcpFallbackDialOpts {
                dst_sa: closed_sa,
                attempt_timeout: Duration::from_millis(150),
                protector: &prot,
                tcp_mss: None,
                tcp_window_clamp: None,
                is_tg_dc: false,
                sni_host: Some(host),
                gfe_cache: &gfe_cache,
                ngen: 1,
            },
            closed_port,
        )
        .await;
        assert!(res.is_err());
    }

    // Eligible host on reachable address connects normally without touching GFE fallback.
    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _stream = connect_tcp_with_fallbacks_inner(
        TcpFallbackDialOpts {
            dst_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), local_port),
            attempt_timeout: Duration::from_millis(300),
            protector: &prot,
            tcp_mss: None,
            tcp_window_clamp: None,
            is_tg_dc: false,
            sni_host: Some("youtubei.googleapis.com"),
            gfe_cache: &gfe_cache,
            ngen: 1,
        },
        local_port,
    )
    .await?;
    assert!(accept_task.await?.is_ok());
    Ok(())
}

#[tokio::test]
async fn wa_vip_fallback_connects_to_cached_ip_for_mmg_and_skips_chat_and_regional_media(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let blocked_wa_vip = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
    let working_wa_vip = IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32));
    let vip_failover = RuntimeVipFailover::default();
    let prot: SharedProtector = Arc::new(bootfi_transport::NoopProtector);

    vip_failover
        .wa
        .record_working_ip(1, blocked_wa_vip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(vip_failover.wa.cached_ip(1, blocked_wa_vip), None);
    vip_failover
        .wa
        .record_working_ip(1, blocked_wa_vip, working_wa_vip);
    assert_eq!(
        vip_failover.wa.cached_ip(1, blocked_wa_vip),
        Some(working_wa_vip)
    );

    assert!(is_whatsapp_mmx_eligible_host("mmg.whatsapp.net"));
    assert!(is_whatsapp_mmx_eligible_host("www.whatsapp.com"));
    assert!(!is_whatsapp_mmx_eligible_host("e1.whatsapp.net"));
    assert!(!is_whatsapp_mmx_eligible_host("g.whatsapp.net"));
    assert!(!is_whatsapp_mmx_eligible_host("chat.cdn.whatsapp.net"));
    assert!(!is_whatsapp_mmx_eligible_host(
        "media-arn2-1.cdn.whatsapp.net"
    ));
    assert!(!is_whatsapp_mmx_eligible_host(
        "media.fhel3-1.fna.whatsapp.net"
    ));

    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);
    let closed_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), closed_port);
    for host in [
        "e1.whatsapp.net",
        "chat.cdn.whatsapp.net",
        "media.fhel3-1.fna.whatsapp.net",
    ] {
        let res = connect_tcp_with_fallbacks_inner(
            TcpFallbackDialOpts {
                dst_sa: closed_sa,
                attempt_timeout: Duration::from_millis(150),
                protector: &prot,
                tcp_mss: None,
                tcp_window_clamp: None,
                is_tg_dc: false,
                sni_host: Some(host),
                gfe_cache: &vip_failover,
                ngen: 1,
            },
            closed_port,
        )
        .await;
        assert!(res.is_err());
    }

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _stream = connect_tcp_with_fallbacks_inner(
        TcpFallbackDialOpts {
            dst_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), local_port),
            attempt_timeout: Duration::from_millis(300),
            protector: &prot,
            tcp_mss: None,
            tcp_window_clamp: None,
            is_tg_dc: false,
            sni_host: Some("mmg.whatsapp.net"),
            gfe_cache: &vip_failover,
            ngen: 1,
        },
        local_port,
    )
    .await?;
    assert!(accept_task.await?.is_ok());
    Ok(())
}

#[test]
fn classify_flow_service_maps_sni_dc_ip_and_packages() {
    assert_eq!(
        classify_flow_service(
            Some("mmg.whatsapp.net"),
            IpAddr::V4(Ipv4Addr::new(157, 240, 1, 54)),
            None,
            None,
        ),
        Some("whatsapp")
    );
    assert_eq!(
        classify_flow_service(
            None,
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)),
            None,
            None,
        ),
        Some("telegram")
    );
    assert_eq!(
        classify_flow_service(
            None,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            Some("com.whatsapp"),
            None,
        ),
        Some("whatsapp")
    );
    assert_eq!(
        classify_flow_service(
            None,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            Some("com.google.android.youtube"),
            None,
        ),
        Some("youtube")
    );
    assert_eq!(
        classify_flow_service(
            Some("example.com"),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            Some("com.android.chrome"),
            None,
        ),
        None
    );
}

#[test]
fn service_runtime_health_tracks_stalls_and_fallbacks_without_wiping_failures() {
    let mut health = BTreeMap::new();

    // Explicit fallback succeeded after raw_oob failed: records fallback_count & last_failed_strategy
    // WITHOUT incrementing success_count or wiping consecutive_failures.
    apply_service_health_update(
        &mut health,
        ServiceHealthUpdateInput {
            service_category: "whatsapp",
            strategy_name: Some("split1_disorder_sni".to_string()),
            failed_explicit_strategy: Some("raw_oob".to_string()),
            down_bytes: 20_000,
            midstream_stall: false,
            used_fallback: true,
            failure: None,
        },
    );
    let wa = health.get("whatsapp").cloned().unwrap_or_default();
    assert_eq!(wa.fallback_count, 1);
    assert_eq!(wa.fallback_success_count, 1);
    assert_eq!(wa.success_count, 0);
    assert_eq!(wa.last_failed_strategy.as_deref(), Some("raw_oob"));

    // Mid-stream 16KB stall increments failure_count, stall_count, and consecutive_failures.
    apply_service_health_update(
        &mut health,
        ServiceHealthUpdateInput {
            service_category: "whatsapp",
            strategy_name: Some("raw_oob".to_string()),
            failed_explicit_strategy: Some("raw_oob".to_string()),
            down_bytes: 16_384,
            midstream_stall: true,
            used_fallback: false,
            failure: Some(FailureClass::BlackholeZeroDownstream),
        },
    );
    let wa2 = health.get("whatsapp").cloned().unwrap_or_default();
    assert_eq!(wa2.failure_count, 1);
    assert_eq!(wa2.stall_count, 1);
    assert_eq!(wa2.consecutive_failures, 1);
    assert_eq!(wa2.last_failed_strategy.as_deref(), Some("raw_oob"));

    // Clean YouTube success does NOT touch WhatsApp and updates YouTube cleanly.
    apply_service_health_update(
        &mut health,
        ServiceHealthUpdateInput {
            service_category: "youtube",
            strategy_name: Some("raw_split".to_string()),
            failed_explicit_strategy: None,
            down_bytes: 64_000,
            midstream_stall: false,
            used_fallback: false,
            failure: None,
        },
    );
    let yt = health.get("youtube").cloned().unwrap_or_default();
    assert_eq!(yt.success_count, 1);
    assert_eq!(yt.consecutive_failures, 0);
    assert_eq!(yt.active_strategy.as_deref(), Some("raw_split"));
    assert_eq!(
        health.get("whatsapp").map(|w| w.consecutive_failures),
        Some(1)
    );
}

#[test]
fn service_health_events_throttle_repeated_failures_and_emit_recovery_immediately() {
    let mut h = ServiceRuntimeHealth {
        consecutive_failures: 1,
        ..Default::default()
    };
    assert!(!should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 0,
        current: &h,
        midstream_stall: false,
        used_fallback: false,
        down_bytes: 0,
        failure_present: true,
        last_emit_ms: None,
        now_ms: 1_000,
    }));

    h.consecutive_failures = 2;
    assert!(should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 1,
        current: &h,
        midstream_stall: false,
        used_fallback: false,
        down_bytes: 0,
        failure_present: true,
        last_emit_ms: None,
        now_ms: 2_000,
    }));

    h.consecutive_failures = 3;
    assert!(!should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 2,
        current: &h,
        midstream_stall: false,
        used_fallback: false,
        down_bytes: 0,
        failure_present: true,
        last_emit_ms: Some(2_000),
        now_ms: 6_999,
    }));
    assert!(should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 2,
        current: &h,
        midstream_stall: false,
        used_fallback: false,
        down_bytes: 0,
        failure_present: true,
        last_emit_ms: Some(2_000),
        now_ms: 7_000,
    }));

    h.consecutive_failures = 0;
    assert!(should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 3,
        current: &h,
        midstream_stall: false,
        used_fallback: false,
        down_bytes: 1_024,
        failure_present: false,
        last_emit_ms: Some(7_000),
        now_ms: 7_100,
    }));

    let reserve = ServiceRuntimeHealth {
        fallback_success_count: 1,
        ..Default::default()
    };
    assert!(should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 0,
        current: &reserve,
        midstream_stall: false,
        used_fallback: true,
        down_bytes: 512,
        failure_present: false,
        last_emit_ms: None,
        now_ms: 10_000,
    }));
    assert!(!should_emit_service_health_event(ServiceHealthEmitCheck {
        previous_consecutive: 0,
        current: &reserve,
        midstream_stall: false,
        used_fallback: true,
        down_bytes: 512,
        failure_present: false,
        last_emit_ms: Some(10_000),
        now_ms: 12_000,
    }));
}

#[test]
fn runtime_vip_failover_stores_cf_clean_edges() {
    let failover = RuntimeVipFailover::default();
    let blocked = IpAddr::V4(Ipv4Addr::new(104, 16, 12, 5));
    let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 67, 0, 1)), 8443);
    failover.cf.record_success(Some(blocked), clean);
    assert_eq!(failover.cf.cached_for_blocked(Some(blocked)), vec![clean]);
}

#[tokio::test]
async fn whatsapp_noise_bypasses_oob_ttl_and_mss_clamping() -> Result<(), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut wa_frame = b"WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
    wa_frame.extend_from_slice(&[0x7au8; 32]);
    let expected = wa_frame.clone();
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
        domain_rule_id: Some("whatsapp".into()),
        resolved_domain: Some("g.whatsapp.net".into()),
        prefer_direct: false,
        quality: QualityProfile::Voice,
        attempt_timeout: Duration::from_secs(1),
        started: Instant::now(),
        pre_up_bytes: wa_frame.len() as u64,
        client_done: false,
        initial: wa_frame,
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
        let mut resp = vec![0x00, 0x00, 0x40, 0x1a, 0x3e];
        resp.resize(3 + 0x40, 0x33);
        stream.write_all(&resp).await?;
        stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    };
    let ((), srv_res) = tokio::join!(client, server);
    srv_res?;
    let chunk = down_rx
        .recv()
        .await
        .ok_or("expected Noise ServerHello response")?;
    assert_eq!(&chunk[..4], &[0x00, 0x00, 0x40, 0x1a]);
    let mut saw_direct = false;
    while let Ok(msg) = tel_rx.try_recv() {
        if let TelemetryMsg::ServiceHealthUpdate { strategy_name, .. } = msg {
            assert_eq!(strategy_name.as_deref(), Some("direct"));
            saw_direct = true;
        }
    }
    assert!(saw_direct, "expected whatsapp direct health telemetry");
    Ok(())
}

#[tokio::test]
async fn whatsapp_split_ed_and_wa_noise_handshake_streams_without_deadlock(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let part1 = b"ED\x00\x01\x00\x00\x04edge".to_vec();
    let part2 = b"WA\x06\x03".to_vec();
    let mut part3 = vec![0x00, 0x00, 0x24, 0x12, 0x22, 0x0a, 0x20];
    part3.extend_from_slice(&[0x5au8; 32]);

    let mut expected_handshake = Vec::new();
    expected_handshake.extend_from_slice(&part1);
    expected_handshake.extend_from_slice(&part2);
    expected_handshake.extend_from_slice(&part3);

    let (up_tx, up_rx) = mpsc::channel(8);
    let (down_tx, mut down_rx) = mpsc::channel(8);
    let (tel_tx, _tel_rx) = mpsc::channel(8);
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Ttl3DisorderOob,
        tcp_mss: Some(88),
        fake_ttl: 3,
        ..LocalCompatProfile::default()
    };

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut got = vec![0u8; expected_handshake.len()];
        stream.read_exact(&mut got).await?;
        assert_eq!(got, expected_handshake);

        let mut srv_hello = vec![0x00, 0x00, 0x40, 0x1a, 0x3e];
        srv_hello.resize(3 + 0x40, 0x22);
        stream.write_all(&srv_hello).await?;
        stream.flush().await?;

        // Bidirectional chat message exchange after handshake completes.
        let mut chat_in = [0u8; 9];
        stream.read_exact(&mut chat_in).await?;
        assert_eq!(&chat_in, b"PING_CHAT");
        stream.write_all(b"PONG_CHAT").await?;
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
        app_pkg: Some("com.whatsapp".into()),
        domain_rule_id: Some("whatsapp".into()),
        resolved_domain: Some("g.whatsapp.net".into()),
        prefer_direct: false,
        quality: QualityProfile::Voice,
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

    tokio::time::sleep(Duration::from_millis(120)).await;
    up_tx.send(part2).await?;
    tokio::time::sleep(Duration::from_millis(120)).await;
    up_tx.send(part3).await?;

    let srv_hello_chunk = tokio::time::timeout(Duration::from_secs(3), down_rx.recv())
        .await?
        .ok_or("expected ServerHello after split ED+WA handshake")?;
    assert_eq!(&srv_hello_chunk[..4], &[0x00, 0x00, 0x40, 0x1a]);

    up_tx.send(b"PING_CHAT".to_vec()).await?;
    up_tx.send(Vec::new()).await?;
    let mut chat_out = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv()).await? {
        if chunk.is_empty() {
            break;
        }
        chat_out.extend_from_slice(&chunk);
    }
    assert_eq!(&chat_out, b"PONG_CHAT");

    client_task.await?;
    server.await??;
    Ok(())
}
