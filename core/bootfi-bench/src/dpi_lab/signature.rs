//! Synthetic "TSPU-in-a-box" DPI lab and transport scorecard for reproducible local E2E testing.
//!
//! Covers three deterministic loopback profiles:
//! - `SignatureDpi`: blocks an unsplit TLS ClientHello whose first TCP read contains the target SNI.
//! - `BehavioralDpi`: stalls single uplink HTTP POST payloads above `16 KiB` and enforces rapid-burst
//!   handshake spacing (`> 3` handshakes within `400 ms`).
//! - `ThreeLockGauntlet`: combines Layer 1 (blocked direct IP), Layer 2 (unsplit outer relay SNI
//!   reset), and Layer 3 (origin geo-block `403 unsupported_country_region_territory`).

use bootfi_model::LocalCompatProfile;
use bootfi_transport::{write_tcp_initial_with_strategy, DesyncStrategy};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

pub(super) fn compute_scorecard(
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

pub(super) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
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
