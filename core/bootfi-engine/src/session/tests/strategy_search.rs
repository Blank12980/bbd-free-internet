//! Permanent Stage 0 + Stage 1 strategy search tests (PR fast suite + `#[ignore]` full sweep).
//! Covers all 6 evasion families, 10-handshakes/10s host budget, provisional vs confirmed winners,
//! 16 KB / 30 KB mid-record freezes, 1369 B record-boundary Level 2 suspicion, network outage
//! discrimination, explicit-mode shared search, and attributed `InBandOrchestrator` updates.

use super::super::pumps::{
    pump_tcp_stream_detailed, PumpExitReason, TcpDetailedPumpCtx, TcpPumpOpts, TlsRecordCursor,
};
use super::super::tcp_compat_flow::continue_local_compat_tcp_with_initial;
use super::super::tcp_compat_race::{apply_post_pump_outcomes, PumpFinalizeCtx};
use super::super::tcp_compat_tg_wa::InitialCompatArgs;
use super::super::types::{RuntimeVipFailover, SessionTrafficMonitor, TelemetryMsg};
use crate::inband_orchestrator::{
    detect_pq_or_ech_in_client_hello, InBandContext, InBandFailureSignal, InBandOrchestrator,
};
use bootfi_model::{
    IpFamily, IrProtocolContext, LocalCompatProfile, NodeConfig, NodeKind, QualityProfile,
    TcpDesyncMode,
};
use bootfi_transport::local_compat::test_hooks;
use bootfi_transport::{
    DesyncStrategy, DesyncStrategyCache, NoopProtector, ObservedFailureKind, AUTO_CHAIN,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

fn build_synthetic_tls_client_hello(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let sni_list_len = 3 + host_bytes.len();
    let sni_ext_len = 2 + sni_list_len;
    let mut ext = Vec::new();
    ext.extend_from_slice(&[0x00, 0x00]); // server_name
    ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(host_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let blen = body.len() as u32;
    hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn make_tls_app_record(payload_len: usize, fill: u8) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload_len);
    rec.extend_from_slice(&[0x17, 0x03, 0x03]);
    rec.extend_from_slice(&(payload_len as u16).to_be_bytes());
    rec.resize(5 + payload_len, fill);
    rec
}

fn make_tls_server_hello_reply(extra_payload: &[u8]) -> Vec<u8> {
    let mut rec = vec![0x16, 0x03, 0x03, 0x00, 0x10];
    rec.extend_from_slice(&[0x02; 16]);
    rec.extend_from_slice(extra_payload);
    rec
}

#[derive(Clone, Copy)]
enum MockDpiBehavior {
    RstOthers,
    SilentDropOthers,
}

async fn run_one_live_flow(
    addr: SocketAddr,
    host: &str,
    compat: LocalCompatProfile,
    cache: Arc<DesyncStrategyCache>,
    gfe: Arc<RuntimeVipFailover>,
) -> (Vec<u8>, Vec<TelemetryMsg>) {
    let hello = build_synthetic_tls_client_hello(host);
    let (_up_tx, up_rx) = mpsc::channel(8);
    let (down_tx, mut down_rx) = mpsc::channel::<Vec<u8>>(32);
    let (tel_tx, mut tel_rx) = mpsc::channel(16);
    let node = NodeConfig {
        kind: NodeKind::LocalCompat(compat.clone()),
        ..NodeConfig::direct_default()
    };
    let flow = continue_local_compat_tcp_with_initial(InitialCompatArgs {
        node,
        compat,
        eff_family: IpFamily::V4,
        dst_sa: addr,
        app_pkg: None,
        domain_rule_id: Some("youtube".to_string()),
        resolved_domain: Some(host.to_string()),
        prefer_direct: false,
        quality: QualityProfile::Video,
        attempt_timeout: Duration::from_secs(2),
        started: Instant::now(),
        pre_up_bytes: hello.len() as u64,
        client_done: false,
        initial: hello,
        extra_roots: Vec::new(),
        protector: Arc::new(NoopProtector),
        desync_cache: cache,
        tg_ws_cache: Arc::default(),
        gfe_cache: gfe,
        to_upstream_rx: up_rx,
        from_upstream_tx: down_tx,
        wake: Arc::default(),
        tel_tx,
        sid: 1,
        ngen: 7,
        pver: 1,
    });
    let collect = async {
        let mut out = Vec::new();
        while let Some(chunk) = down_rx.recv().await {
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
        }
        out
    };
    let ((), received) = tokio::join!(flow, collect);
    let mut msgs = Vec::new();
    while let Ok(m) = tel_rx.try_recv() {
        msgs.push(m);
    }
    (received, msgs)
}

async fn drain_client_hello(sock: &mut TcpStream, min_bytes: usize) {
    let mut got = 0usize;
    let mut buf = [0u8; 256];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    while got < min_bytes {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, sock.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => got += n,
            Ok(Err(_)) => break,
        }
    }
}

async fn run_dpi_scenario(
    allowed: DesyncStrategy,
    behavior: MockDpiBehavior,
    host: &str,
) -> Result<(bool, usize), std::io::Error> {
    let expected_hello_len = build_synthetic_tls_client_hello(host).len();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handshakes = Arc::new(AtomicUsize::new(0));
    let hs_srv = Arc::clone(&handshakes);
    let srv_handle = tokio::spawn(async move {
        let mut hold_sockets = Vec::new();
        loop {
            let Ok((mut sock, peer)) = listener.accept().await else {
                break;
            };
            hs_srv.fetch_add(1, Ordering::Relaxed);
            drain_client_hello(&mut sock, expected_hello_len).await;
            let strat = test_hooks::last_strategy_for_port(peer.port());
            if strat == Some(allowed) {
                let reply = make_tls_server_hello_reply(&make_tls_app_record(64, 0xAB));
                let _ = sock.write_all(&reply).await;
                let _ = sock.shutdown().await;
                let mut eof_buf = [0u8; 16];
                let _ =
                    tokio::time::timeout(Duration::from_millis(250), sock.read(&mut eof_buf)).await;
                break;
            }
            match behavior {
                MockDpiBehavior::RstOthers => {
                    drop(sock);
                }
                MockDpiBehavior::SilentDropOthers => {
                    hold_sockets.push(sock);
                }
            }
        }
    });

    let cache = Arc::new(DesyncStrategyCache::default());
    let gfe = Arc::new(RuntimeVipFailover::default());
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Auto,
        ..LocalCompatProfile::default()
    };
    let (data, _) = tokio::time::timeout(
        Duration::from_secs(12),
        run_one_live_flow(addr, host, compat, Arc::clone(&cache), gfe),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "scenario timed out"))?;
    srv_handle.abort();
    Ok((!data.is_empty(), handshakes.load(Ordering::Relaxed)))
}

#[tokio::test]
async fn stage1_live_rst_and_silent_drop_cover_all_6_families_in_one_connection(
) -> Result<(), std::io::Error> {
    // One representative strategy from each of the 6 evasion families:
    // EarlyRecord, RawSplit, Oob, HoldTimeout, MicroRecord, FakeTtl.
    let representatives = [
        (
            DesyncStrategy::EarlyTwo,
            MockDpiBehavior::RstOthers,
            "fam-early.example",
        ),
        (
            DesyncStrategy::RawSplitSni,
            MockDpiBehavior::RstOthers,
            "fam-split.example",
        ),
        (
            DesyncStrategy::RawOobSni,
            MockDpiBehavior::RstOthers,
            "fam-oob.example",
        ),
        (
            DesyncStrategy::EarlyTwoHold,
            MockDpiBehavior::RstOthers,
            "fam-hold.example",
        ),
        (
            DesyncStrategy::TlsRecMicro16,
            MockDpiBehavior::RstOthers,
            "fam-micro.example",
        ),
        (
            DesyncStrategy::FakeTtlWhitelist,
            MockDpiBehavior::RstOthers,
            "fam-fakettl.example",
        ),
        // Also verify silent-drop path finds a family outside the old first-8 narrow slice.
        (
            DesyncStrategy::TlsRecMicro16,
            MockDpiBehavior::SilentDropOthers,
            "fam-drop.example",
        ),
    ];

    for (target, behavior, host) in representatives {
        let (ok, attempts) = run_dpi_scenario(target, behavior, host).await?;
        assert!(
            ok,
            "live AUTO search must find {target:?} (attempts={attempts}, host={host})"
        );
        assert!(
            attempts <= 10,
            "single-connection search for {target:?} exceeded 10 handshakes ({attempts})"
        );
    }
    Ok(())
}

#[tokio::test]
async fn stage1_parallel_4_flows_respect_10_per_10s_budget_and_reuse_provisional_winner(
) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handshakes = Arc::new(AtomicUsize::new(0));
    let winners_served = Arc::new(AtomicUsize::new(0));
    let hs_srv = Arc::clone(&handshakes);
    let ws_srv = Arc::clone(&winners_served);
    let release_long_flows = Arc::new(Notify::new());
    let rel_srv = Arc::clone(&release_long_flows);

    let host = "parallel.example.org";
    let expected_hello_len = build_synthetic_tls_client_hello(host).len();
    // Mock DPI only accepts `RawOobSni` (3rd/4th family), RSTs others, and KEEPS winning
    // connections OPEN (like HTTP/2) until `release_long_flows` fires!
    let srv_handle = tokio::spawn(async move {
        let mut active_handlers = Vec::new();
        loop {
            let Ok((mut sock, peer)) = listener.accept().await else {
                break;
            };
            hs_srv.fetch_add(1, Ordering::Relaxed);
            let ws = Arc::clone(&ws_srv);
            let rel = Arc::clone(&rel_srv);
            active_handlers.push(tokio::spawn(async move {
                drain_client_hello(&mut sock, expected_hello_len).await;
                if test_hooks::last_strategy_for_port(peer.port())
                    == Some(DesyncStrategy::RawOobSni)
                {
                    let reply = make_tls_server_hello_reply(&make_tls_app_record(64, 0x55));
                    let _ = sock.write_all(&reply).await;
                    ws.fetch_add(1, Ordering::Relaxed);
                    // Keep HTTP/2 flow open so sibling flows MUST rely on provisional winner!
                    let _ = tokio::time::timeout(Duration::from_secs(3), rel.notified()).await;
                    let _ = sock.shutdown().await;
                    let mut eof_buf = [0u8; 16];
                    let _ =
                        tokio::time::timeout(Duration::from_millis(250), sock.read(&mut eof_buf))
                            .await;
                } else {
                    drop(sock);
                }
            }));
        }
    });

    let cache = Arc::new(DesyncStrategyCache::default());
    let gfe = Arc::new(RuntimeVipFailover::default());
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::Auto,
        ..LocalCompatProfile::default()
    };

    // Spawn 4 parallel flows simultaneously.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&cache);
        let g = Arc::clone(&gfe);
        let cp = compat.clone();
        handles.push(tokio::spawn(async move {
            run_one_live_flow(addr, host, cp, c, g).await
        }));
    }

    // Wait until all 4 flows have received their ServerHello (while connections are still open!).
    let wait_ok = tokio::time::timeout(Duration::from_secs(6), async {
        while winners_served.load(Ordering::Relaxed) < 4 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .is_ok();
    release_long_flows.notify_waiters();
    for h in handles {
        let (data, _) = h.await.map_err(std::io::Error::other)?;
        assert!(!data.is_empty(), "every parallel flow must receive data");
    }
    srv_handle.abort();

    assert!(
        wait_ok,
        "all 4 parallel flows must succeed while conn 1 is still open"
    );
    let total_hs = handshakes.load(Ordering::Relaxed);
    assert!(
        total_hs <= 10,
        "4 parallel flows must make <= 10 handshakes in 10s, made {total_hs}"
    );
    let snap = cache.metrics_snapshot();
    assert!(snap.max_handshakes_per_host_10s <= 10);
    assert!(snap.last_first_working_answer_ms.is_some());
    Ok(())
}

#[tokio::test]
async fn stage1_freeze_16k_and_30k_mid_record_penalized_never_success() -> Result<(), std::io::Error>
{
    for (cutoff_bytes, record_size) in [(16_384usize, 16_384usize), (30_720usize, 4_096usize)] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            // Send complete records up to just before cutoff, then send an incomplete TLS record
            // and freeze (keep socket open, sending nothing).
            let mut sent = 0usize;
            while sent + 5 + record_size < cutoff_bytes {
                let rec = make_tls_app_record(record_size, 0x33);
                sock.write_all(&rec).await?;
                sent += rec.len();
            }
            // Start a 16 KB TLS record and send only part of it so total bytes >= cutoff_bytes
            // (>= 10_240 B) while stopping strictly mid-record!
            let partial_payload = if sent == 0 { 14_000usize } else { 2_048usize };
            let mut partial = vec![0x17, 0x03, 0x03, 0x40, 0x00]; // declares 16_384 bytes
            partial.resize(5 + partial_payload, 0x44);
            sock.write_all(&partial).await?;
            // Hold open without sending the remaining bytes.
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<(), std::io::Error>(())
        });

        let mut client = TcpStream::connect(addr).await?;
        let (_up_tx, mut up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel::<Vec<u8>>(64);
        let drain = tokio::spawn(async move {
            while let Some(c) = down_rx.recv().await {
                if c.is_empty() {
                    break;
                }
            }
        });
        let wake = Notify::new();
        let monitor = Arc::new(SessionTrafficMonitor::default());
        let report = pump_tcp_stream_detailed(
            &mut client,
            &mut up_rx,
            &down_tx,
            &wake,
            TcpPumpOpts {
                compat: None,
                first_write: false,
                initial_up: 200,
                initial_down: 0,
                restore_clamp_at_bytes: None,
                enable_16k_stall_watchdog: true,
                idle_timeout: Duration::from_secs(30),
                is_video_quality: true,
            },
            TcpDetailedPumpCtx {
                down_prefix: &[],
                is_tls: true,
                tcp_rtt_ms: Some(20),
                traffic_monitor: Some(&monitor),
                first_down_sample: None,
                stall_timeout_override: Some(Duration::from_millis(120)),
            },
        )
        .await;
        let _ = drain.await;
        srv.abort();

        assert_eq!(
            report.exit_reason,
            PumpExitReason::MidRecordStall,
            "cutoff {cutoff_bytes} B must be detected as MidRecordStall"
        );
        assert!(report.midstream_stall);
        assert!(report.down_bytes >= 10_240);

        // Verify post-pump attribution revokes provisional winner and never confirms it.
        let cache = DesyncStrategyCache::default();
        let gfe = RuntimeVipFailover::default();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let strat_idx = 0usize; // RawSplitSni
        cache.publish_provisional_winner(1, ip, Some("freeze.example"), strat_idx);
        assert_eq!(
            cache.host_winner_index(1, false, Some("freeze.example")),
            Some(0)
        );

        let (_tx2, mut rx2) = mpsc::channel(1);
        let (dtx2, _drx2) = mpsc::channel(1);
        let (tel_tx, _tel_rx) = mpsc::channel(8);
        apply_post_pump_outcomes(
            report,
            &[],
            Some(strat_idx),
            Some(AUTO_CHAIN[strat_idx]),
            Some(20),
            50,
            PumpFinalizeCtx {
                node_id: "compat".to_string(),
                eff_family: IpFamily::V4,
                dst_ip: ip,
                is_tls_hello: true,
                is_plain_http: false,
                allow_tls_rec: true,
                nano_live_enabled: false,
                svc_cat: Some("youtube"),
                host_key: Some("freeze.example"),
                effective_host: Some("freeze.example"),
                inband_host: "freeze.example",
                inband_proto: IrProtocolContext::Tls,
                initial: &[],
                quality: QualityProfile::Video,
                started: Instant::now(),
                pre_up_bytes: 200,
                used_fallback: false,
                explicit_mode_info: None,
                desync_cache: &cache,
                gfe_cache: &gfe,
                to_upstream_rx: &mut rx2,
                from_upstream_tx: &dtx2,
                wake: &wake,
                tel_tx: &tel_tx,
                sid: 1,
                ngen: 1,
                pver: 1,
            },
        )
        .await;
        assert_eq!(
            cache.host_winner_index(1, false, Some("freeze.example")),
            None,
            "mid-record freeze must revoke provisional winner and NEVER confirm it"
        );
        assert_eq!(
            cache.host_failure_kind(1, false, Some("freeze.example")),
            Some(ObservedFailureKind::MidstreamStall)
        );
    }
    Ok(())
}

#[tokio::test]
async fn stage1_freeze_1369b_boundary_3x_never_success_triggers_suspicion(
) -> Result<(), std::io::Error> {
    let cache = DesyncStrategyCache::default();
    let gfe = RuntimeVipFailover::default();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let host = "cf-boundary.example";
    cache.publish_provisional_winner(1, ip, Some(host), 0);

    let (tel_tx, mut tel_rx) = mpsc::channel(16);
    let wake = Notify::new();

    // 3 consecutive flows freezing cleanly on a 1369-byte TLS record boundary around ~16.4 KB.
    for round in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            // 12 complete 1369-byte records = 16,488 bytes, ending cleanly on a record boundary!
            for _ in 0..12 {
                let rec = make_tls_app_record(1369, 0x22);
                sock.write_all(&rec).await?;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<(), std::io::Error>(())
        });

        let mut client = TcpStream::connect(addr).await?;
        let (_up_tx, mut up_rx) = mpsc::channel(4);
        let (down_tx, mut down_rx) = mpsc::channel::<Vec<u8>>(64);
        // Drain all 12 records, then close the client receiver after 150 ms of silence
        // (simulating user/browser abandoning the hung 16 KB load).
        let client_sim = tokio::spawn(async move {
            let mut got = 0usize;
            while got < 12 * (5 + 1369) {
                match down_rx.recv().await {
                    Some(c) if !c.is_empty() => got += c.len(),
                    _ => break,
                }
            }
            tokio::time::sleep(Duration::from_millis(160)).await;
            drop(down_rx);
        });

        let report = pump_tcp_stream_detailed(
            &mut client,
            &mut up_rx,
            &down_tx,
            &wake,
            TcpPumpOpts {
                compat: None,
                first_write: false,
                initial_up: 200,
                initial_down: 0,
                restore_clamp_at_bytes: None,
                enable_16k_stall_watchdog: true,
                idle_timeout: Duration::from_secs(30),
                is_video_quality: true,
            },
            TcpDetailedPumpCtx {
                down_prefix: &[],
                is_tls: true,
                tcp_rtt_ms: Some(20),
                traffic_monitor: Some(&gfe.traffic_monitor),
                first_down_sample: None,
                stall_timeout_override: Some(Duration::from_millis(100)),
            },
        )
        .await;
        let _ = client_sim.await;
        srv.abort();

        assert_eq!(
            report.exit_reason,
            PumpExitReason::BoundaryStallSuspected,
            "round {round}: 1369B boundary freeze must report BoundaryStallSuspected"
        );
        assert!(!report.midstream_stall);

        let (_tx2, mut rx2) = mpsc::channel(1);
        let (dtx2, _drx2) = mpsc::channel(1);
        apply_post_pump_outcomes(
            report,
            &[],
            Some(0),
            Some(AUTO_CHAIN[0]),
            Some(20),
            50,
            PumpFinalizeCtx {
                node_id: "compat".to_string(),
                eff_family: IpFamily::V4,
                dst_ip: ip,
                is_tls_hello: true,
                is_plain_http: false,
                allow_tls_rec: true,
                nano_live_enabled: false,
                svc_cat: Some("discord"),
                host_key: Some(host),
                effective_host: Some(host),
                inband_host: host,
                inband_proto: IrProtocolContext::Tls,
                initial: &[],
                quality: QualityProfile::Video,
                started: Instant::now(),
                pre_up_bytes: 200,
                used_fallback: false,
                explicit_mode_info: None,
                desync_cache: &cache,
                gfe_cache: &gfe,
                to_upstream_rx: &mut rx2,
                from_upstream_tx: &dtx2,
                wake: &wake,
                tel_tx: &tel_tx,
                sid: 1,
                ngen: 1,
                pver: 1,
            },
        )
        .await;
    }

    // After 3rd consecutive boundary stall: provisional winner revoked AND suspicion event emitted!
    assert_eq!(cache.host_winner_index(1, false, Some(host)), None);
    let mut saw_suspicion = false;
    while let Ok(msg) = tel_rx.try_recv() {
        if matches!(
            msg,
            TelemetryMsg::ServiceBoundaryStallSuspected {
                service_category: "discord",
                ..
            }
        ) {
            saw_suspicion = true;
        }
    }
    assert!(
        saw_suspicion,
        "3 consecutive boundary stalls must emit ServiceBoundaryStallSuspected"
    );
    Ok(())
}

#[tokio::test]
async fn stage1_network_outage_silence_is_not_penalized_while_isolated_stall_is(
) -> Result<(), std::io::Error> {
    // 1. Network outage: two flows simultaneously active, then BOTH go completely silent.
    let monitor = Arc::new(SessionTrafficMonitor::default());
    let now_ms = bootfi_policy::Clock::now_ms(&bootfi_policy::SystemClock);
    let _sibling_guard = monitor.register_flow(now_ms);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await?;
        let rec = make_tls_app_record(10_240, 0x11);
        sock.write_all(&rec).await?;
        let mut partial = vec![0x17, 0x03, 0x03, 0x40, 0x00];
        partial.resize(5 + 1_024, 0x22);
        sock.write_all(&partial).await?;
        tokio::time::sleep(Duration::from_secs(2)).await;
        Ok::<(), std::io::Error>(())
    });

    let mut client = TcpStream::connect(addr).await?;
    let (_up_tx, mut up_rx) = mpsc::channel(4);
    let (down_tx, mut down_rx) = mpsc::channel::<Vec<u8>>(32);
    let drain = tokio::spawn(async move {
        while let Some(c) = down_rx.recv().await {
            if c.is_empty() {
                break;
            }
        }
    });
    let wake = Notify::new();
    let report = pump_tcp_stream_detailed(
        &mut client,
        &mut up_rx,
        &down_tx,
        &wake,
        TcpPumpOpts {
            compat: None,
            first_write: false,
            initial_up: 100,
            initial_down: 0,
            restore_clamp_at_bytes: None,
            enable_16k_stall_watchdog: true,
            idle_timeout: Duration::from_secs(30),
            is_video_quality: true,
        },
        TcpDetailedPumpCtx {
            down_prefix: &[],
            is_tls: true,
            tcp_rtt_ms: Some(20),
            traffic_monitor: Some(&monitor),
            first_down_sample: None,
            stall_timeout_override: Some(Duration::from_millis(120)),
        },
    )
    .await;
    let _ = drain.await;
    srv.abort();
    assert_eq!(
        report.exit_reason,
        PumpExitReason::NetworkOutageSilence,
        "simultaneous silence with recently active sibling must be classified as NetworkOutageSilence"
    );
    assert!(!report.midstream_stall);

    // 2. Verify TlsRecordCursor cleanly tracks fragmented 5-byte headers & rejects non-TLS.
    let mut cur = TlsRecordCursor::new(true);
    cur.feed(&[0x17, 0x03]); // partial header
    assert!(cur.mid_record());
    cur.feed(&[0x03, 0x00, 0x04, 1, 2]); // 2 of 4 payload bytes
    assert!(cur.mid_record());
    cur.feed(&[3, 4]); // record complete
    assert!(!cur.mid_record());
    cur.feed(b"HTTP/1.1 200 OK"); // non-TLS -> disables cursor
    assert!(!cur.mid_record());
    Ok(())
}

#[tokio::test]
async fn stage1_explicit_mode_uses_shared_claim_and_stage3_orchestrator_attribution(
) -> Result<(), std::io::Error> {
    // Verify Nano is disabled in live traffic by default (Stage 3.4).
    assert!(
        !LocalCompatProfile::default()
            .effective_search_flags()
            .nano_live_enabled
    );

    // Verify Stage 1.3 InBandOrchestrator::record_failure_of & record_success_of + Stage 3.4 features.
    let orch = InBandOrchestrator::new();
    let first = orch
        .record_failure_of(
            "orch.example",
            InBandFailureSignal::IncomingRst,
            None,
            InBandContext {
                ch_bytes: 1940,
                has_pq_or_ech: true,
                ..Default::default()
            },
            1_000,
        )
        .unwrap_or_else(|| panic!("expected initial strategy"));
    // Unrelated strategy failure must NOT advance Nano's pointer!
    let still_first = orch
        .record_failure_of(
            "orch.example",
            InBandFailureSignal::IncomingRst,
            Some("completely_unrelated_strategy"),
            InBandContext::default(),
            2_000,
        )
        .unwrap_or_else(|| panic!("expected same strategy"));
    assert_eq!(still_first.legacy_name, first.legacy_name);
    // Failure of the pinned strategy DOES advance Nano's pointer.
    let second = orch
        .record_failure_of(
            "orch.example",
            InBandFailureSignal::IncomingRst,
            Some(&first.legacy_name),
            InBandContext::default(),
            3_000,
        )
        .unwrap_or_else(|| panic!("expected next strategy"));
    assert_ne!(second.legacy_name, first.legacy_name);
    // Success of a strategy outside Nano's top-K retires the Nano override instead of pinning wrong one.
    orch.record_success_of(
        "orch.example",
        IrProtocolContext::Tls,
        Some("strategy_not_in_topk"),
        4_000,
    );
    assert!(orch.active_strategy("orch.example", 5_000).is_none());

    // PQ/ECH feature detection.
    let small_ch = build_synthetic_tls_client_hello("a.example");
    assert!(!detect_pq_or_ech_in_client_hello(&small_ch));
    let mut big_ch = small_ch;
    big_ch.resize(1500, 0x00);
    assert!(detect_pq_or_ech_in_client_hello(&big_ch));

    // Stage 1.5 Explicit mode: configured `RawSplit` is RST'd by DPI, only `TlsRecMicro16`
    // (NOT in the deleted 10-item `extras` list!) succeeds.
    let explicit_hello_len = build_synthetic_tls_client_hello("explicit.example").len();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, peer)) = listener.accept().await else {
                break;
            };
            drain_client_hello(&mut sock, explicit_hello_len).await;
            if test_hooks::last_strategy_for_port(peer.port())
                == Some(DesyncStrategy::TlsRecMicro16)
            {
                let reply = make_tls_server_hello_reply(&make_tls_app_record(64, 0x77));
                let _ = sock.write_all(&reply).await;
                let _ = sock.shutdown().await;
                let mut eof_buf = [0u8; 16];
                let _ =
                    tokio::time::timeout(Duration::from_millis(250), sock.read(&mut eof_buf)).await;
            } else {
                drop(sock);
            }
        }
    });

    let cache = Arc::new(DesyncStrategyCache::default());
    let gfe = Arc::new(RuntimeVipFailover::default());
    let compat = LocalCompatProfile {
        desync_mode: TcpDesyncMode::RawSplit,
        ..LocalCompatProfile::default()
    };
    let (data1, msgs1) = tokio::time::timeout(
        Duration::from_secs(10),
        run_one_live_flow(
            addr,
            "explicit.example",
            compat.clone(),
            Arc::clone(&cache),
            Arc::clone(&gfe),
        ),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "explicit flow 1 timed out"))?;
    assert!(
        !data1.is_empty(),
        "explicit mode must discover TlsRecMicro16 via shared claim_next"
    );
    assert!(msgs1.iter().any(|m| matches!(
        m,
        TelemetryMsg::ServiceHealthUpdate {
            used_fallback: true,
            failed_explicit_strategy: Some(s),
            ..
        } if s == "raw_split"
    )));

    // Second flow immediately reuses the confirmed winner without retrying broken RawSplit!
    let (data2, _) = tokio::time::timeout(
        Duration::from_secs(5),
        run_one_live_flow(addr, "explicit.example", compat, Arc::clone(&cache), gfe),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "explicit flow 2 timed out"))?;
    assert!(!data2.is_empty());
    srv_handle.abort();
    Ok(())
}

/// Drains all TLS records of a ClientHello (whether intact or split into micro/hold records)
/// until at least `expected_body_len` handshake payload bytes have arrived, so `write_tcp_initial_with_strategy`
/// finishes cleanly before the mock server replies and shuts down.
async fn drain_tls_client_hello_records(
    sock: &mut TcpStream,
    first_byte: u8,
    expected_body_len: usize,
) {
    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1_500);
    loop {
        let mut pos = 0usize;
        let mut body_bytes = 0usize;
        while pos + 5 <= buf.len() && buf[pos] == 0x16 && buf[pos + 1] == 0x03 {
            let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if pos + 5 + rec_len > buf.len() {
                break;
            }
            body_bytes += rec_len;
            pos += 5 + rec_len;
        }
        if body_bytes >= expected_body_len {
            break;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem.min(Duration::from_millis(250)), sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

/// Full 49-strategy catalogue sweep (scheduled nightly CI; run with `-- --ignored`).
#[tokio::test]
#[ignore]
async fn stage0_full_49_catalogue_sweep_scheduled() -> Result<(), std::io::Error> {
    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut handles = Vec::with_capacity(AUTO_CHAIN.len());
    for &target in &AUTO_CHAIN {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            let host = format!("sweep-{}.example", bootfi_transport::strategy_name(target));
            let expected_body_len = build_synthetic_tls_client_hello(&host)
                .len()
                .saturating_sub(5);
            let listener = TcpListener::bind("127.0.0.1:0").await.ok()?;
            let addr = listener.local_addr().ok()?;
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, peer)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut first = [0u8; 1];
                        let got =
                            tokio::time::timeout(Duration::from_millis(350), sock.read(&mut first))
                                .await;
                        let Ok(Ok(1)) = got else {
                            drop(sock);
                            return;
                        };
                        if test_hooks::last_strategy_for_port(peer.port()) == Some(target) {
                            drain_tls_client_hello_records(&mut sock, first[0], expected_body_len)
                                .await;
                            let reply = make_tls_server_hello_reply(&make_tls_app_record(32, 0x99));
                            let _ = sock.write_all(&reply).await;
                            let _ = sock.shutdown().await;
                            let mut sink = [0u8; 64];
                            let _ = tokio::time::timeout(
                                Duration::from_millis(400),
                                sock.read(&mut sink),
                            )
                            .await;
                        }
                        drop(sock);
                    });
                }
            });
            let cache = Arc::new(DesyncStrategyCache::default());
            let gfe = Arc::new(RuntimeVipFailover::default());
            let compat = LocalCompatProfile::default();
            let mut found = false;
            // Across sequential connections (simulating 10 s budget windows elapsing while keeping
            // all failures/cooldowns/Bayesian scores intact), every strategy in AUTO_CHAIN is found.
            for conn_round in 0..8 {
                let flow_res = tokio::time::timeout(
                    Duration::from_secs(12),
                    run_one_live_flow(
                        addr,
                        &host,
                        compat.clone(),
                        Arc::clone(&cache),
                        Arc::clone(&gfe),
                    ),
                )
                .await;
                let Ok((data, _)) = flow_res else {
                    break;
                };
                if !data.is_empty() {
                    found = true;
                    break;
                }
                if conn_round < 7 {
                    cache.reset_host_handshake_window_for_test(7, addr.ip(), &host);
                }
            }
            srv.abort();
            Some((target, found))
        }));
    }
    let mut missed = Vec::new();
    for handle in handles {
        match handle.await {
            Ok(Some((target, true))) => {
                let _ = target;
            }
            Ok(Some((target, false))) => missed.push(target),
            Ok(None) | Err(_) => {
                return Err(std::io::Error::other("sweep worker task failed"));
            }
        }
    }
    assert!(
        missed.is_empty(),
        "Auto live search failed to discover strategies in 49-strategy catalogue sweep: {missed:?}"
    );
    Ok(())
}
