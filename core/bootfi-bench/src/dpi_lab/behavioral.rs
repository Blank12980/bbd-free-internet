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
    connect_xdrive_relay, connect_xhttp_relay, DesyncStrategy, NoopProtector, TlsClientProfile,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::signature::*;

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
        bootfi_transport::XhttpRelayConnectReq {
            cfg: &cfg,
            target_host: "api.example.com",
            target_port: 443,
            auth_token: None,
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(2),
        },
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
        bootfi_transport::XhttpRelayConnectReq {
            cfg: &cfg,
            target_host: "chatgpt.com",
            target_port: 443,
            auth_token: None,
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(2),
        },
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
        bootfi_transport::XdriveRelayConnectReq {
            cfg: &cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token: None,
            s3_secret_key: None,
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(3),
        },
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
