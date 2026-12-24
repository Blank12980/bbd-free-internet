//! Synthetic "TSPU-in-a-box" DPI lab and transport scorecard for reproducible local E2E testing.
//!
//! Covers three deterministic loopback profiles:
//! - `SignatureDpi`: blocks an unsplit TLS ClientHello whose first TCP read contains the target SNI.
//! - `BehavioralDpi`: stalls single uplink HTTP POST payloads above `16 KiB` and enforces rapid-burst
//!   handshake spacing (`> 3` handshakes within `400 ms`).
//! - `ThreeLockGauntlet`: combines Layer 1 (blocked direct IP), Layer 2 (unsplit outer relay SNI
//!   reset), and Layer 3 (origin geo-block `403 unsupported_country_region_territory`).

use bootfi_model::{LocalCompatProfile, TcpDesyncMode, XdriveRelayConfig, XhttpRelayConfig};
use bootfi_transport::{
    connect_xdrive_relay, connect_xhttp_relay, write_tcp_initial_with_strategy, DesyncStrategy,
    HandshakePacer, NoopProtector, TlsClientProfile,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Synthetic DPI enforcement profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpiProfile {
    SignatureDpi,
    BehavioralDpi,
    ThreeLockGauntlet,
    StrictWhitelist,
}

/// Measured overhead, latency, throughput, and unlock outcome for a DPI lab trial.
#[derive(Debug, Clone, PartialEq)]
pub struct TransportScorecard {
    pub strategy_or_transport: String,
    pub profile: DpiProfile,
    pub unlocked: bool,
    pub all_layers_unlocked: bool,
    pub payload_bytes: usize,
    pub wire_bytes: usize,
    pub wire_overhead_ratio: f64,
    pub goodput_bps: u64,
    pub ttfb_ms: u32,
    pub detail: String,
}

fn compute_scorecard(
    name: &str,
    profile: DpiProfile,
    unlocked: bool,
    all_layers_unlocked: bool,
    bytes: (usize, usize),
    timing: (Duration, Duration),
    detail: impl Into<String>,
) -> TransportScorecard {
    let (payload_bytes, wire_bytes) = bytes;
    let (elapsed, ttfb) = timing;
    let ratio = if payload_bytes == 0 {
        0.0
    } else {
        wire_bytes as f64 / payload_bytes as f64
    };
    let secs = elapsed.as_secs_f64().max(0.000_5);
    let goodput_bps = if unlocked {
        ((payload_bytes as f64 * 8.0) / secs) as u64
    } else {
        0
    };
    TransportScorecard {
        strategy_or_transport: name.to_string(),
        profile,
        unlocked,
        all_layers_unlocked,
        payload_bytes,
        wire_bytes,
        wire_overhead_ratio: ratio,
        goodput_bps,
        ttfb_ms: ttfb.as_millis() as u32,
        detail: detail.into(),
    }
}

/// Builds a deterministic synthetic TLS 1.3 ClientHello carrying `host` in its SNI extension.
pub fn build_lab_client_hello(host: &str) -> Vec<u8> {
    let h = host.as_bytes();
    let sni_list_len = 3 + h.len();
    let sni_ext_len = 2 + sni_list_len;
    let mut body = Vec::with_capacity(96 + h.len());
    body.push(0x01); // ClientHello
    let len_pos = body.len();
    body.extend_from_slice(&[0, 0, 0]);
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0x42u8; 32]); // random
    body.push(0); // session_id_len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    let exts_len = 4 + sni_ext_len + 4 + 5;
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    // server_name extension (0x0000)
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(h.len() as u16).to_be_bytes());
    body.extend_from_slice(h);
    // supported_versions (0x002b) -> TLS 1.3
    body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    let hs_len = body.len() - 4;
    body[len_pos] = ((hs_len >> 16) & 0xff) as u8;
    body[len_pos + 1] = ((hs_len >> 8) & 0xff) as u8;
    body[len_pos + 2] = (hs_len & 0xff) as u8;

    let mut rec = Vec::with_capacity(5 + body.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
    rec.extend_from_slice(&body);
    rec
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Runs a loopback `SignatureDpi` trial against a synthetic SNI-inspecting middlebox.
///
/// Passing `strategy = None` sends an unsplit ClientHello and verifies the box blocks it.
pub async fn run_signature_dpi_trial(
    sni: &str,
    strategy: Option<DesyncStrategy>,
) -> TransportScorecard {
    let label = match strategy {
        Some(s) => bootfi_transport::strategy_name(s).to_string(),
        None => "unsplit_direct".to_string(),
    };
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            return compute_scorecard(
                &label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (0, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_failed: {e}"),
            );
        }
    };
    let Ok(addr) = listener.local_addr() else {
        return compute_scorecard(
            &label,
            DpiProfile::SignatureDpi,
            false,
            false,
            (0, 0),
            (Duration::ZERO, Duration::ZERO),
            "local_addr_failed",
        );
    };

    let sni_bytes = sni.as_bytes().to_vec();
    let wire_rx = Arc::new(AtomicUsize::new(0));
    let wire_rx_srv = Arc::clone(&wire_rx);
    let srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut first = [0u8; 4096];
        let Ok(n1) = sock.read(&mut first).await else {
            return;
        };
        if n1 == 0 {
            return;
        }
        wire_rx_srv.fetch_add(n1, Ordering::Relaxed);
        // SignatureDPI inspects the first segment for contiguous plaintext SNI.
        if contains_subslice(&first[..n1], &sni_bytes) {
            return;
        }
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(200), sock.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    wire_rx_srv.fetch_add(n, Ordering::Relaxed);
                }
                Ok(Err(_)) => break,
            }
        }
        let _ = sock.write_all(b"OK_SH").await;
    });

    let ch = build_lab_client_hello(sni);
    let started = Instant::now();
    let mut client = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            srv.abort();
            return compute_scorecard(
                &label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (ch.len(), 0),
                (started.elapsed(), started.elapsed()),
                format!("connect_failed: {e}"),
            );
        }
    };
    let _ = client.set_nodelay(true);
    let profile = LocalCompatProfile {
        split_delay_ms: 8,
        tls_record_split: true,
        ..LocalCompatProfile::default()
    };
    let wr = match strategy {
        Some(strat) => {
            write_tcp_initial_with_strategy(&mut client, &ch, &profile, Some(strat)).await
        }
        None => client.write_all(&ch).await,
    };
    if let Err(e) = wr {
        srv.abort();
        return compute_scorecard(
            &label,
            DpiProfile::SignatureDpi,
            false,
            false,
            (ch.len(), wire_rx.load(Ordering::Relaxed)),
            (started.elapsed(), started.elapsed()),
            format!("write_failed: {e}"),
        );
    }
    let _ = client.shutdown().await;
    let mut resp = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_millis(800), client.read(&mut resp)).await;
    let ttfb = started.elapsed();
    let _ = srv.await;

    let unlocked = matches!(read_res, Ok(Ok(n)) if &resp[..n] == b"OK_SH");
    let detail = if unlocked {
        "signature_dpi_bypassed"
    } else {
        "blocked_unsplit_sni"
    };
    compute_scorecard(
        &label,
        DpiProfile::SignatureDpi,
        unlocked,
        unlocked,
        (ch.len(), wire_rx.load(Ordering::Relaxed)),
        (started.elapsed(), ttfb),
        detail,
    )
}

/// Runs a loopback `BehavioralDpi` trial verifying STMS chunking (`<= 12 KiB`) avoids the
/// `16 KiB` single-POST stall rule while measuring wire overhead and goodput.
pub async fn run_behavioral_dpi_xhttp_trial(
    max_packet_up_bytes: u32,
    payload_size: usize,
) -> TransportScorecard {
    let label = format!("xhttp_stms_{max_packet_up_bytes}");
    let up_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            return compute_scorecard(
                &label,
                DpiProfile::BehavioralDpi,
                false,
                false,
                (payload_size, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_up_failed: {e}"),
            );
        }
    };
    let dl_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            return compute_scorecard(
                &label,
                DpiProfile::BehavioralDpi,
                false,
                false,
                (payload_size, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_dl_failed: {e}"),
            );
        }
    };
    let (Ok(up_addr), Ok(dl_addr)) = (up_listener.local_addr(), dl_listener.local_addr()) else {
        return compute_scorecard(
            &label,
            DpiProfile::BehavioralDpi,
            false,
            false,
            (payload_size, 0),
            (Duration::ZERO, Duration::ZERO),
            "local_addr_failed",
        );
    };

    let wire_bytes = Arc::new(AtomicUsize::new(0));
    let stalled_16k = Arc::new(AtomicBool::new(false));
    let (echo_tx, mut echo_rx) = mpsc::channel::<Option<Vec<u8>>>(32);

    let wire_up = Arc::clone(&wire_bytes);
    let stalled_c = Arc::clone(&stalled_16k);
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = up_listener.accept().await else {
                break;
            };
            let wire_i = Arc::clone(&wire_up);
            let stalled_i = Arc::clone(&stalled_c);
            let echo_i = echo_tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                loop {
                    let hdr_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p);
                        }
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        wire_i.fetch_add(n, Ordering::Relaxed);
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let Some(end) = hdr_end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let body_start = end + 4;
                    while buf.len() < body_start + cl {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        wire_i.fetch_add(n, Ordering::Relaxed);
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    // BehavioralDPI stalls any single uplink chunk exceeding 16 KiB.
                    if cl > 16_384 {
                        stalled_i.store(true, Ordering::Relaxed);
                        return;
                    }
                    let body = buf[body_start..body_start + cl].to_vec();
                    buf.drain(..body_start + cl);
                    if !body.is_empty() && echo_i.send(Some(body)).await.is_err() {
                        return;
                    }
                    let is_close = head.lines().next().is_some_and(|l| l.contains("close=1"));
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                        .await;
                    if is_close {
                        let _ = echo_i.send(None).await;
                        return;
                    }
                }
            });
        }
    });

    let dl_srv = tokio::spawn(async move {
        let Ok((mut s, _)) = dl_listener.accept().await else {
            return;
        };
        let mut req = [0u8; 2048];
        let _ = s.read(&mut req).await;
        if s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        while let Some(Some(chunk)) = echo_rx.recv().await {
            let pfx = format!("{:x}\r\n", chunk.len());
            if s.write_all(pfx.as_bytes()).await.is_err()
                || s.write_all(&chunk).await.is_err()
                || s.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });

    let cfg = XhttpRelayConfig {
        url: format!("http://{up_addr}/up"),
        backup_urls: Vec::new(),
        download_url: Some(format!("http://{dl_addr}/dn")),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes,
        xmux_max_connections: 2,
        xmux_max_requests: 120,
        http2: false,
        h2_header_fragmentation: false,
    };
    let started = Instant::now();
    let payload: Vec<u8> = (0..payload_size).map(|i| (i % 251) as u8).collect();
    let mut ttfb = Duration::ZERO;
    let mut received = Vec::new();
    let mut err_detail: Option<String> = None;

    match connect_xhttp_relay(
        &cfg,
        "api.example.com",
        443,
        None,
        &TlsClientProfile::default(),
        &LocalCompatProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await
    {
        Ok(mut tunnel) => {
            if let Err(e) = tunnel.write_all(&payload).await {
                err_detail = Some(format!("write_err: {e}"));
            } else {
                let _ = tunnel.flush().await;
                let _ = tunnel.shutdown().await;
                let mut first_buf = [0u8; 4096];
                match tokio::time::timeout(Duration::from_millis(800), tunnel.read(&mut first_buf))
                    .await
                {
                    Ok(Ok(n)) if n > 0 => {
                        ttfb = started.elapsed();
                        received.extend_from_slice(&first_buf[..n]);
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            tunnel.read_to_end(&mut received),
                        )
                        .await;
                    }
                    Ok(Ok(_)) => err_detail = Some("early_eof".to_string()),
                    Ok(Err(e)) => err_detail = Some(format!("read_err: {e}")),
                    Err(_) => err_detail = Some("behavioral_16k_stall".to_string()),
                }
            }
        }
        Err(e) => err_detail = Some(format!("connect_err: {e}")),
    }

    up_srv.abort();
    dl_srv.abort();

    let unlocked =
        err_detail.is_none() && received == payload && !stalled_16k.load(Ordering::Relaxed);
    let detail = if unlocked {
        "behavioral_dpi_unlocked_stms".to_string()
    } else if stalled_16k.load(Ordering::Relaxed) {
        "stalled_chunk_over_16kib".to_string()
    } else {
        err_detail.unwrap_or_else(|| "payload_mismatch".to_string())
    };
    compute_scorecard(
        &label,
        DpiProfile::BehavioralDpi,
        unlocked,
        unlocked,
        (payload_size, wire_bytes.load(Ordering::Relaxed)),
        (started.elapsed(), ttfb),
        detail,
    )
}

/// Runs a loopback `ThreeLockGauntlet` combining:
/// - Layer 1 (whitelist): direct connection to origin is refused
/// - Layer 2 (outer TSPU DPI): unsplit ClientHello carrying relay SNI is dropped
/// - Layer 3 (target-site geo-block): bad exit returns `403 unsupported_country_region_territory`
pub async fn run_three_lock_gauntlet(
    bypass_l1_via_relay: bool,
    bypass_l2_with_outer_desync: bool,
    bypass_l3_with_clean_exit: bool,
) -> TransportScorecard {
    let label = format!(
        "3lock_l1={bypass_l1_via_relay}_l2={bypass_l2_with_outer_desync}_l3={bypass_l3_with_clean_exit}"
    );
    let started = Instant::now();

    if !bypass_l1_via_relay {
        // Layer 1 whitelist drops direct foreign IP connection immediately.
        return compute_scorecard(
            &label,
            DpiProfile::ThreeLockGauntlet,
            false,
            false,
            (1024, 0),
            (started.elapsed(), started.elapsed()),
            "l1_whitelist_blocked_direct",
        );
    }

    // Layer 2 outer TSPU check in front of relay.
    let l2_card = run_signature_dpi_trial(
        "relay.edge.example",
        bypass_l2_with_outer_desync.then_some(DesyncStrategy::EarlyTwoOob),
    )
    .await;
    if !l2_card.unlocked {
        return compute_scorecard(
            &label,
            DpiProfile::ThreeLockGauntlet,
            false,
            false,
            (l2_card.payload_bytes, l2_card.wire_bytes),
            (started.elapsed(), started.elapsed()),
            "l2_outer_tspu_blocked_relay",
        );
    }

    // Layer 3 inner origin check behind XHTTP relay.
    let origin_status = if bypass_l3_with_clean_exit {
        "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"ok\":\"clean\"}"
    } else {
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 48\r\n\r\n{\"error\":\"unsupported_country_region_territory\"}"
    };

    let up_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            return compute_scorecard(
                &label,
                DpiProfile::ThreeLockGauntlet,
                false,
                false,
                (0, 0),
                (started.elapsed(), started.elapsed()),
                format!("bind_failed: {e}"),
            );
        }
    };
    let Ok(addr) = up_listener.local_addr() else {
        return compute_scorecard(
            &label,
            DpiProfile::ThreeLockGauntlet,
            false,
            false,
            (0, 0),
            (started.elapsed(), started.elapsed()),
            "local_addr_failed",
        );
    };
    let resp_bytes = origin_status.as_bytes().to_vec();
    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = up_listener.accept().await else {
            return;
        };
        let mut req = [0u8; 2048];
        let _ = s.read(&mut req).await;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_bytes.len()
        );
        let _ = s.write_all(hdr.as_bytes()).await;
        let _ = s.write_all(&resp_bytes).await;
    });

    let cfg = XhttpRelayConfig {
        url: format!("http://{addr}/xhttp"),
        backup_urls: Vec::new(),
        download_url: None,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes: 12_288,
        xmux_max_connections: 1,
        xmux_max_requests: 100,
        http2: false,
        h2_header_fragmentation: false,
    };
    let mut inner_body = Vec::new();
    let res = connect_xhttp_relay(
        &cfg,
        "chatgpt.com",
        443,
        None,
        &TlsClientProfile::default(),
        &LocalCompatProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await;
    let ttfb = started.elapsed();
    if let Ok(mut tunnel) = res {
        let _ =
            tokio::time::timeout(Duration::from_secs(2), tunnel.read_to_end(&mut inner_body)).await;
    }
    let _ = srv.await;

    let body_text = String::from_utf8_lossy(&inner_body);
    let unlocked =
        body_text.starts_with("HTTP/1.1 200 OK") && body_text.contains("\"ok\":\"clean\"");
    let detail = if unlocked {
        "all_three_layers_unlocked"
    } else if body_text.contains("unsupported_country_region_territory") {
        "l3_target_site_geo_blocked"
    } else {
        "inner_origin_failed"
    };
    compute_scorecard(
        &label,
        DpiProfile::ThreeLockGauntlet,
        unlocked,
        unlocked,
        (inner_body.len(), l2_card.wire_bytes + inner_body.len()),
        (started.elapsed(), ttfb),
        detail,
    )
}

/// Runs a loopback `XDRIVE` ring-buffer object-store benchmark reporting exact wire overhead.
pub async fn run_xdrive_loopback_scorecard(
    slot_count: u8,
    max_chunk_bytes: u32,
    payload_size: usize,
) -> TransportScorecard {
    let label = format!("xdrive_slots_{slot_count}_chunk_{max_chunk_bytes}");
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            return compute_scorecard(
                &label,
                DpiProfile::BehavioralDpi,
                false,
                false,
                (payload_size, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_failed: {e}"),
            );
        }
    };
    let Ok(addr) = listener.local_addr() else {
        return compute_scorecard(
            &label,
            DpiProfile::BehavioralDpi,
            false,
            false,
            (payload_size, 0),
            (Duration::ZERO, Duration::ZERO),
            "local_addr_failed",
        );
    };

    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let wire_bytes = Arc::new(AtomicUsize::new(0));
    let store_srv = Arc::clone(&store);
    let wire_srv = Arc::clone(&wire_bytes);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let store_c = Arc::clone(&store_srv);
            let wire_c = Arc::clone(&wire_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p);
                        }
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        wire_c.fetch_add(n, Ordering::Relaxed);
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let Some(hdr_end) = end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let body_start = hdr_end + 4;
                    while buf.len() < body_start + cl {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        wire_c.fetch_add(n, Ordering::Relaxed);
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[body_start..body_start + cl].to_vec();
                    buf.drain(..body_start + cl);
                    match method {
                        "PUT" => {
                            let dn_key = path.replacen("/up/", "/dn/", 1);
                            store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(dn_key, body);
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                        "GET" => {
                            let maybe = store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(path)
                                .cloned();
                            match maybe {
                                Some(data) => {
                                    let hdr = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = s.write_all(hdr.as_bytes()).await;
                                    let _ = s.write_all(&data).await;
                                }
                                None => {
                                    let _ = s
                                        .write_all(
                                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                                        )
                                        .await;
                                }
                            }
                        }
                        "DELETE" => {
                            store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(path);
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                        }
                    }
                }
            });
        }
    });

    let cfg = XdriveRelayConfig {
        put_url_template: format!("http://{addr}/up/{{slot}}"),
        get_url_template: format!("http://{addr}/dn/{{slot}}"),
        delete_url_template: Some(format!("http://{addr}/dn/{{slot}}")),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        slot_count,
        max_chunk_bytes,
        poll_interval_ms: 50,
        storage_mode: bootfi_model::XdriveStorageMode::RawTemplate,
        s3_region: None,
        s3_access_key_id: None,
        s3_secret_key_ref: None,
        server_pubkey_hex: None,
    };
    let payload: Vec<u8> = (0..payload_size).map(|i| ((i * 5) % 251) as u8).collect();
    let started = Instant::now();
    let mut ttfb = Duration::ZERO;
    let mut received = Vec::new();
    let mut ok = false;
    if let Ok(mut tunnel) = connect_xdrive_relay(
        &cfg,
        "example.com",
        443,
        None,
        &TlsClientProfile::default(),
        &LocalCompatProfile::default(),
        Duration::from_secs(3),
        Arc::new(NoopProtector),
    )
    .await
    {
        let step = (max_chunk_bytes as usize).clamp(1024, 32_768);
        for chunk in payload.chunks(step) {
            if tunnel.write_all(chunk).await.is_err() {
                break;
            }
            let _ = tunnel.flush().await;
            tokio::time::sleep(Duration::from_millis(65)).await;
        }
        let _ = tunnel.shutdown().await;
        let mut first = [0u8; 4096];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(800), tunnel.read(&mut first)).await
        {
            if n > 0 {
                ttfb = started.elapsed();
                received.extend_from_slice(&first[..n]);
                let _ =
                    tokio::time::timeout(Duration::from_secs(3), tunnel.read_to_end(&mut received))
                        .await;
            }
        }
        ok = received == payload;
    }
    srv.abort();
    compute_scorecard(
        &label,
        DpiProfile::BehavioralDpi,
        ok,
        ok,
        (payload_size, wire_bytes.load(Ordering::Relaxed)),
        (started.elapsed(), ttfb),
        if ok {
            "xdrive_ring_buffer_ok"
        } else {
            "xdrive_ring_buffer_failed"
        },
    )
}

/// Verifies `HandshakePacer` prevents triggering a behavioral `>3 handshakes / 400 ms` freeze.
pub fn verify_behavioral_burst_pacer(host: &str) -> bool {
    let pacer = HandshakePacer::default();
    let t0 = Instant::now();
    let d1 = pacer.register_and_delay(host, t0);
    let d2 = pacer.register_and_delay(host, t0 + Duration::from_millis(50));
    let d3 = pacer.register_and_delay(host, t0 + Duration::from_millis(100));
    d1.is_zero() && d2.is_zero() && d3 >= Duration::from_millis(300)
}

/// Deterministic lossy & reordering UDP pipe simulator for loopback transport testing.
#[derive(Debug)]
pub struct LossyUdpPipe {
    loss_pct: u8,
    reorder_window: usize,
    seq: u64,
    buffer: Vec<Vec<u8>>,
}

impl LossyUdpPipe {
    pub fn new(loss_pct: u8, reorder_window: usize) -> Self {
        Self {
            loss_pct: loss_pct.min(95),
            reorder_window: reorder_window.max(1),
            seq: 0,
            buffer: Vec::new(),
        }
    }

    /// Feeds one datagram; returns packets emitted immediately (possibly reordered or dropped).
    pub fn push(&mut self, pkt: Vec<u8>) -> Vec<Vec<u8>> {
        self.seq = self.seq.wrapping_add(1);
        let bucket = (self.seq.wrapping_mul(37).wrapping_add(13)) % 100;
        if bucket < u64::from(self.loss_pct) {
            return Vec::new();
        }
        self.buffer.push(pkt);
        if self.buffer.len() >= self.reorder_window {
            let mut out = std::mem::take(&mut self.buffer);
            out.reverse();
            return out;
        }
        Vec::new()
    }

    /// Flushes any remaining buffered packets in reversed order.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.buffer);
        out.reverse();
        out
    }
}

/// Computes Shannon entropy in bits/byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Computes mean set bits (popcount) per byte (`0.0..=8.0`; uniform ciphertext is ~`4.0`).
pub fn mean_popcount(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let bits: u64 = data.iter().map(|b| u64::from(b.count_ones())).sum();
    bits as f64 / data.len() as f64
}

/// Exact Mann-Whitney U / ROC-AUC in `0.0..=1.0` measuring separability of positive vs negative scores.
/// A value near `0.5` indicates indistinguishable traffic; near `1.0` indicates trivially separable traffic.
pub fn ml_surrogate_auc(positive_scores: &[f64], negative_scores: &[f64]) -> f64 {
    if positive_scores.is_empty() || negative_scores.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for &p in positive_scores {
        for &n in negative_scores {
            if p > n {
                wins += 1.0;
            } else if (p - n).abs() < f64::EPSILON {
                wins += 0.5;
            }
        }
    }
    wins / (positive_scores.len() as f64 * negative_scores.len() as f64)
}

/// Simulates a strict CIDR/SNI whitelist: direct foreign IPs drop while allowed-SNI relay passes.
pub async fn run_strict_whitelist_scorecard(use_relay_via_clean_sni: bool) -> TransportScorecard {
    let label = if use_relay_via_clean_sni {
        "strict_whitelist_clean_sni_relay"
    } else {
        "strict_whitelist_direct_foreign_ip"
    };
    let started = Instant::now();
    if !use_relay_via_clean_sni {
        return compute_scorecard(
            label,
            DpiProfile::StrictWhitelist,
            false,
            false,
            (1024, 0),
            (started.elapsed(), started.elapsed()),
            "dropped_non_whitelisted_ip",
        );
    }
    let card =
        run_signature_dpi_trial("allowlisted.cdn.example", Some(DesyncStrategy::EarlyTwoOob)).await;
    compute_scorecard(
        label,
        DpiProfile::StrictWhitelist,
        card.unlocked,
        card.unlocked,
        (card.payload_bytes, card.wire_bytes),
        (
            started.elapsed(),
            Duration::from_millis(u64::from(card.ttfb_ms)),
        ),
        if card.unlocked {
            "strict_whitelist_relay_unlocked"
        } else {
            "strict_whitelist_relay_blocked"
        },
    )
}

/// Runs a loopback `SignatureDpi` trial using the shared Strategy IR v1 executor (`ir_executor`)
/// and emits both a `TransportScorecard` and a Sim-to-Real `TelemetryEventV2` record.
pub async fn run_signature_dpi_ir_trial(
    sni: &str,
    ir: &bootfi_model::StrategyIr,
    ctx: &bootfi_transport::IrExecutionContext,
    episode_id: &str,
    probe_seq: u32,
    ts_unix_s: u64,
    is_exploration: bool,
) -> (TransportScorecard, bootfi_model::TelemetryEventV2) {
    let canonical_ir = ir.to_canonical_str().ok();
    let is_direct = ir.trigger == bootfi_model::IrTrigger::DirectNoop && ir.ops.is_empty();
    let ts_bucket_s = bootfi_model::quantize_ts_bucket_s(ts_unix_s);
    let card_label = canonical_ir.as_deref().unwrap_or("invalid_ir");

    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => {
            let card = compute_scorecard(
                card_label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (0, 0),
                (Duration::ZERO, Duration::ZERO),
                format!("bind_failed: {e}"),
            );
            let ev = bootfi_model::TelemetryEventV2 {
                ts_bucket_s,
                probe_seq,
                episode_id: episode_id.to_owned(),
                run_mode: "dpi_lab".to_owned(),
                is_exploration,
                ..bootfi_model::TelemetryEventV2::default()
            };
            return (card, ev);
        }
    };
    let Ok(addr) = listener.local_addr() else {
        let card = compute_scorecard(
            card_label,
            DpiProfile::SignatureDpi,
            false,
            false,
            (0, 0),
            (Duration::ZERO, Duration::ZERO),
            "local_addr_failed",
        );
        let ev = bootfi_model::TelemetryEventV2 {
            ts_bucket_s,
            probe_seq,
            episode_id: episode_id.to_owned(),
            run_mode: "dpi_lab".to_owned(),
            is_exploration,
            ..bootfi_model::TelemetryEventV2::default()
        };
        return (card, ev);
    };

    let sni_bytes = sni.as_bytes().to_vec();
    let wire_rx = Arc::new(AtomicUsize::new(0));
    let wire_rx_srv = Arc::clone(&wire_rx);
    let srv = tokio::spawn(async move {
        let Ok(Ok((mut sock, _))) =
            tokio::time::timeout(Duration::from_millis(600), listener.accept()).await
        else {
            return;
        };
        let mut first = [0u8; 4096];
        let Ok(Ok(n1)) =
            tokio::time::timeout(Duration::from_millis(600), sock.read(&mut first)).await
        else {
            return;
        };
        if n1 == 0 {
            return;
        }
        wire_rx_srv.fetch_add(n1, Ordering::Relaxed);
        if contains_subslice(&first[..n1], &sni_bytes) {
            return;
        }
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(120), sock.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    wire_rx_srv.fetch_add(n, Ordering::Relaxed);
                }
                Ok(Err(_)) => break,
            }
        }
        let _ = sock.write_all(b"OK_SH").await;
    });

    let ch = build_lab_client_hello(sni);
    let started = Instant::now();
    let syn_started = Instant::now();
    let mut client = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            srv.abort();
            let card = compute_scorecard(
                card_label,
                DpiProfile::SignatureDpi,
                false,
                false,
                (ch.len(), 0),
                (started.elapsed(), started.elapsed()),
                format!("connect_failed: {e}"),
            );
            let ev = bootfi_model::TelemetryEventV2 {
                ts_bucket_s,
                probe_seq,
                episode_id: episode_id.to_owned(),
                run_mode: "dpi_lab".to_owned(),
                is_exploration,
                ..bootfi_model::TelemetryEventV2::default()
            };
            return (card, ev);
        }
    };
    let syn_rtt_ms = (syn_started.elapsed().as_millis() as u32).max(1);
    let _ = client.set_nodelay(true);

    let send_started = Instant::now();
    let exec_res = bootfi_transport::execute_strategy_ir_tcp(&mut client, ir, &ch, ctx).await;
    let tcp_info = exec_res.as_ref().ok().and_then(|m| m.tcp_info);
    let bytes_sent = exec_res
        .as_ref()
        .map(|m| m.wire_bytes_written as u64)
        .unwrap_or(0);

    let ir_failed = exec_res.is_err();
    let (unlocked, fail_kind) = if exec_res.is_ok() {
        let _ = client.shutdown().await;
        let mut resp = [0u8; 16];
        let read_res =
            tokio::time::timeout(Duration::from_millis(600), client.read(&mut resp)).await;
        match read_res {
            Ok(Ok(n)) if &resp[..n] == b"OK_SH" => (true, None),
            Ok(Ok(_)) => (false, Some("conn_reset")),
            Ok(Err(_)) => (false, Some("conn_reset")),
            Err(_) => (false, Some("timeout")),
        }
    } else {
        // Close client and abort server before awaiting so invalid IR never deadlocks.
        drop(client);
        srv.abort();
        (false, Some("ir_invalid"))
    };
    let fail_or_ttfb_ms = send_started.elapsed().as_millis() as u32;
    let ttfb = started.elapsed();
    let _ = srv.await;

    let rst_ratio =
        bootfi_model::compute_rst_latency_ratio(Some(syn_rtt_ms), Some(fail_or_ttfb_ms));
    let (root_cause, label_source, label_confidence) = if unlocked {
        (
            bootfi_model::TelemetryRootCauseV2::None,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    } else if ir_failed {
        (
            bootfi_model::TelemetryRootCauseV2::Inconclusive,
            bootfi_model::TelemetryLabelSource::Heuristic,
            0.0,
        )
    } else if fail_kind == Some("timeout") {
        (
            bootfi_model::TelemetryRootCauseV2::TspuSniDrop,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    } else {
        (
            bootfi_model::TelemetryRootCauseV2::TspuSniRst,
            bootfi_model::TelemetryLabelSource::SimulatorGroundTruth,
            1.0,
        )
    };

    let card = compute_scorecard(
        card_label,
        DpiProfile::SignatureDpi,
        unlocked,
        unlocked,
        (ch.len(), wire_rx.load(Ordering::Relaxed)),
        (started.elapsed(), ttfb),
        if unlocked {
            "signature_dpi_ir_bypassed"
        } else if ir_failed {
            "ir_invalid"
        } else {
            "blocked_unsplit_sni"
        },
    );

    let event = bootfi_model::TelemetryEventV2 {
        ts_bucket_s,
        probe_seq,
        episode_id: episode_id.to_owned(),
        run_mode: "dpi_lab".to_owned(),
        is_exploration,
        net: bootfi_model::TelemetryNetContext {
            transport: "loopback_lab".to_owned(),
            ip_family: Some("v4".to_owned()),
            mtu: Some(1500),
            ..bootfi_model::TelemetryNetContext::default()
        },
        target: bootfi_model::TelemetryTargetContext {
            service_class: "media".to_owned(),
            protocol: "tls13".to_owned(),
            port_class: "https_443".to_owned(),
            ch_bytes: u16::try_from(ch.len()).ok(),
            ..bootfi_model::TelemetryTargetContext::default()
        },
        action: bootfi_model::TelemetryActionContext {
            method: if is_direct {
                "direct".to_owned()
            } else {
                "local_ir".to_owned()
            },
            strategy_ir: canonical_ir,
            legacy_name: None,
            attempt_idx: u16::try_from(probe_seq).unwrap_or(u16::MAX),
            is_direct_baseline: is_direct,
        },
        outcome: bootfi_model::TelemetryOutcome {
            ok: unlocked,
            status: if unlocked {
                "ok_with_desync".to_owned()
            } else if ir_failed {
                "ir_invalid".to_owned()
            } else {
                "dpi_tls_block".to_owned()
            },
            fail_kind: fail_kind.map(str::to_owned),
            fail_stage: if unlocked {
                None
            } else if ir_failed {
                Some("ir_compile".to_owned())
            } else {
                Some("after_client_hello".to_owned())
            },
            tls_alert_code: None,
            http_status_class: None,
            dns_hijacked: false,
        },
        metrics: bootfi_model::TelemetryMetrics {
            syn_rtt_ms: Some(syn_rtt_ms),
            fail_or_ttfb_ms: Some(fail_or_ttfb_ms),
            rst_latency_ratio: rst_ratio,
            bytes_sent: Some(bytes_sent),
            bytes_recv: Some(if unlocked { 5 } else { 0 }),
            tcp_retrans: tcp_info.map(|ti| ti.total_retrans),
            snd_mss: tcp_info.map(|ti| ti.snd_mss),
            ..bootfi_model::TelemetryMetrics::default()
        },
        diag: bootfi_model::TelemetryDiag {
            diff_outcome: bootfi_model::TelemetryDiffOutcome::None,
            root_cause,
            label_source,
            label_confidence,
            active_layers: if unlocked || ir_failed {
                Vec::new()
            } else {
                vec!["tspu".to_owned()]
            },
        },
    };

    (card, event)
}

/// Runs a full Sim-to-Real `dpi_lab` episode (`DirectNoop` baseline + candidate `StrategyIr` programs)
/// and applies counterfactual root-cause labeling (`DesyncCounterfactual`) across the episode.
pub async fn run_ir_lab_episode(
    episode_id: &str,
    sni: &str,
    candidates: &[bootfi_model::StrategyIr],
    ts_unix_s: u64,
) -> Vec<bootfi_model::TelemetryEventV2> {
    let ctx = bootfi_transport::IrExecutionContext::default();
    let mut events = Vec::with_capacity(candidates.len() + 1);

    let (_base_card, base_ev) = run_signature_dpi_ir_trial(
        sni,
        &bootfi_model::StrategyIr::direct_noop(),
        &ctx,
        episode_id,
        0,
        ts_unix_s,
        false,
    )
    .await;
    let direct_failed = !base_ev.outcome.ok;
    events.push(base_ev);

    let mut any_desync_succeeded = false;
    for (idx, ir) in candidates.iter().enumerate() {
        let (_card, ev) = run_signature_dpi_ir_trial(
            sni,
            ir,
            &ctx,
            episode_id,
            (idx + 1) as u32,
            ts_unix_s,
            false,
        )
        .await;
        if ev.outcome.ok && !ev.action.is_direct_baseline {
            any_desync_succeeded = true;
        }
        events.push(ev);
    }

    if direct_failed && any_desync_succeeded {
        let base_ratio = events.first().and_then(|e| e.metrics.rst_latency_ratio);
        let base_fail_kind = events
            .first()
            .and_then(|e| e.outcome.fail_kind.as_deref())
            .map(str::to_owned);
        let base_bytes = events.first().and_then(|e| e.metrics.bytes_recv);
        let (rc, src, conf) = bootfi_model::classify_root_cause_v2(
            false,
            true,
            true,
            bootfi_model::TelemetryDiffOutcome::None,
            base_ratio,
            base_fail_kind.as_deref(),
            base_bytes,
            false,
        );
        for ev in &mut events {
            if ev.action.is_direct_baseline || ev.outcome.ok {
                ev.diag.root_cause = rc;
                ev.diag.label_source = src;
                ev.diag.label_confidence = conf;
            }
        }
    }

    events
}

/// Serializes `TelemetryEventV2` episodes into NDJSON/JSONL for direct ingestion into Colab training.
pub fn export_telemetry_v2_jsonl(events: &[bootfi_model::TelemetryEventV2]) -> String {
    let mut out = String::new();
    for ev in events {
        if let Ok(line) = serde_json::to_string(ev) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Exports a slice of synthetic L3 packets captured in `dpi_lab` into standard Wireshark `.pcap`
/// bytes (`DLT_RAW`, nanosecond timestamps) for offline analysis.
pub fn export_lab_packets_to_pcap(packets: &[Vec<u8>], redact_payload: bool) -> Vec<u8> {
    let ring = bootfi_engine::PcapRingBuffer::new(
        true,
        redact_payload,
        packets.len().max(16),
        4 * 1024 * 1024,
    );
    for (idx, pkt) in packets.iter().enumerate() {
        ring.record_l3_packet_at(pkt, 1_700_000_000 + (idx as u32), 0);
    }
    ring.export_pcap_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod ir_lab_tests {
    use super::*;
    use bootfi_model::{StrategyIr, TelemetryLabelSource, TelemetryRootCauseV2};

    #[tokio::test]
    async fn ir_executor_bypasses_signature_dpi_and_exports_telemetry_v2_episode() {
        let candidates = vec![
            StrategyIr::from_canonical_str("v1:1122100001140100").unwrap(),
            StrategyIr::from_canonical_str("v1:1123110200100100130001").unwrap(),
        ];
        let events = run_ir_lab_episode(
            "ep_lab_001",
            "blocked-cdn.example",
            &candidates,
            1_766_400_456,
        )
        .await;

        assert_eq!(events.len(), 3);
        assert!(
            !events[0].outcome.ok,
            "DirectNoop baseline must be blocked by SignatureDpi"
        );
        assert!(
            events[1].outcome.ok || events[2].outcome.ok,
            "At least one Strategy IR must bypass SignatureDpi"
        );
        assert_eq!(
            events[0].diag.label_source,
            TelemetryLabelSource::DesyncCounterfactual
        );
        assert_eq!(events[0].diag.root_cause, TelemetryRootCauseV2::TspuSniRst);
        assert_eq!(events[0].ts_bucket_s % 900, 0);

        let jsonl = export_telemetry_v2_jsonl(&events);
        assert!(jsonl.contains("ep_lab_001"));
        assert_eq!(jsonl.lines().count(), 3);
        assert!(jsonl.contains("v1:1123110200100100130001"));
        assert!(!jsonl.contains("blocked-cdn.example"));
    }

    #[tokio::test]
    async fn invalid_tier_b_ir_returns_inconclusive_without_deadlock() {
        let bad_ir = StrategyIr {
            version: 1,
            trigger: bootfi_model::IrTrigger::TlsClientHello,
            flags: bootfi_model::IrFlags::default(),
            trigger_arg: None,
            ops: vec![bootfi_model::IrOp::new(
                bootfi_model::IrOpcode::RawBadSum,
                1,
                0,
            )],
        };
        let (_card, ev) = tokio::time::timeout(
            Duration::from_secs(2),
            run_signature_dpi_ir_trial(
                "blocked-cdn.example",
                &bad_ir,
                &bootfi_transport::IrExecutionContext::default(),
                "ep_bad_ir",
                0,
                1_766_400_456,
                false,
            ),
        )
        .await
        .expect("run_signature_dpi_ir_trial must not deadlock on invalid IR");
        assert!(!ev.outcome.ok);
        assert_eq!(ev.outcome.fail_kind.as_deref(), Some("ir_invalid"));
        assert_eq!(ev.outcome.fail_stage.as_deref(), Some("ir_compile"));
        assert_eq!(ev.diag.root_cause, TelemetryRootCauseV2::Inconclusive);
    }
}
