//! Stage 2.5: Browser-like Post-Quantum (X25519MLKEM768) TLS 1.3 ClientHello builder
//! and Stage 2.3 fast ServerHello-only probe (no full handshake / no new crypto crate).

use crate::local_compat::{write_tcp_initial_with_strategy, DesyncStrategy};
use bootfi_model::LocalCompatProfile;
use rand::RngCore;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// IANA named group codepoint for X25519MLKEM768 (Chrome 131+ PQ hybrid key exchange).
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;

/// Encoded byte length of an X25519MLKEM768 key_share entry: 1184 B ML-KEM-768 ek + 32 B X25519.
const X25519_MLKEM768_SHARE_LEN: usize = 1216;

/// Target total TLS ClientHello size matching modern Chrome (~1916–2012 bytes, 2 TCP packets).
const CHROME_PQ_TARGET_LEN: usize = 1940;

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    push_u16(out, ext_type);
    push_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn build_sni_ext_body(host: &str) -> Vec<u8> {
    let h = host.trim().trim_end_matches('.').as_bytes();
    let list_len = 3 + h.len();
    let mut b = Vec::with_capacity(2 + list_len);
    push_u16(&mut b, list_len as u16);
    b.push(0x00); // host_name
    push_u16(&mut b, h.len() as u16);
    b.extend_from_slice(h);
    b
}

/// Generates a syntactically well-formed 1216-byte X25519MLKEM768 key share payload
/// (1184-byte ML-KEM-768 encapsulation key with 12-bit coefficients < q=3329 + 32-byte X25519).
/// Used solely for Stage A ServerHello reachability probes (handshake is not completed).
fn build_mlkem768_x25519_key_share() -> Vec<u8> {
    let mut share = vec![0u8; X25519_MLKEM768_SHARE_LEN];
    // ML-KEM-768 ek = 384 * 3 = 1152 bytes of packed 12-bit polynomials (mod q=3329) + 32-byte rho seed.
    // Pack valid deterministic coefficients (< 3329) across the 1152 bytes so strict decoders accept it.
    let mut rng = rand::thread_rng();
    let mut idx = 0usize;
    let mut seed_buf = [0u8; 64];
    rng.fill_bytes(&mut seed_buf);
    let mut step = 0usize;
    while idx + 3 <= 1152 {
        let a = (u16::from(seed_buf[step % 64]) * 11 + 17) % 3329;
        let b = (u16::from(seed_buf[(step + 1) % 64]) * 13 + 29) % 3329;
        share[idx] = (a & 0xff) as u8;
        share[idx + 1] = (((a >> 8) & 0x0f) | ((b & 0x0f) << 4)) as u8;
        share[idx + 2] = ((b >> 4) & 0xff) as u8;
        idx += 3;
        step += 1;
    }
    // 32-byte rho seed + 32-byte X25519 public key.
    rng.fill_bytes(&mut share[1152..1216]);
    share[1215] &= 0x7f; // valid Curve25519 u-coordinate high bit cleared
    share
}

/// Builds a classical short (~240-byte) TLS 1.3 ClientHello for fast Stage A filtering.
pub fn build_short_client_hello(host: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut x25519 = [0u8; 32];
    rng.fill_bytes(&mut x25519);
    x25519[31] &= 0x7f;

    let mut exts = Vec::with_capacity(180);
    push_ext(&mut exts, 0x0000, &build_sni_ext_body(host));
    // supported_versions: TLS 1.3, TLS 1.2
    push_ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    // supported_groups: x25519, secp256r1
    push_ext(&mut exts, 0x000a, &[0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // signature_algorithms
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x08, 0x06,
        ],
    );
    // key_share: x25519
    let mut ks = Vec::with_capacity(38);
    push_u16(&mut ks, 36);
    push_u16(&mut ks, GROUP_X25519);
    push_u16(&mut ks, 32);
    ks.extend_from_slice(&x25519);
    push_ext(&mut exts, 0x0033, &ks);
    // alpn: http/1.1
    push_ext(
        &mut exts,
        0x0010,
        &[
            0x00, 0x0a, 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );
    // psk_key_exchange_modes
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    wrap_client_hello(
        random,
        &[0u8; 32],
        &[0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b],
        &exts,
    )
}

/// Builds a browser-like ~1940-byte Post-Quantum Chrome TLS 1.3 ClientHello (Stage 2.5):
/// - Includes X25519MLKEM768 (`0x11ec`) + X25519 key shares (~1256 B)
/// - Places `key_share` + GREASE + Chrome extensions BEFORE `server_name`, pushing the SNI
///   beyond byte 1460 (into TCP segment #2) just like modern Chrome's shuffled extensions!
pub fn build_browser_pq_client_hello(host: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut sid = [0u8; 32];
    rng.fill_bytes(&mut sid);
    let pq_share = build_mlkem768_x25519_key_share();
    let mut x25519 = [0u8; 32];
    rng.fill_bytes(&mut x25519);
    x25519[31] &= 0x7f;

    let mut exts = Vec::with_capacity(1900);
    // Leading GREASE extension (0x2a2a)
    push_ext(&mut exts, 0x2a2a, &[]);
    // key_share FIRST (pushes SNI into packet #2 beyond 1460-byte MSS, matching Chrome shuffle!)
    let mut ks_entries = Vec::with_capacity(4 + pq_share.len() + 4 + 32 + 5);
    // GREASE key share (0x4a4a, 1 byte)
    push_u16(&mut ks_entries, 0x4a4a);
    push_u16(&mut ks_entries, 1);
    ks_entries.push(0x00);
    // X25519MLKEM768 (0x11ec)
    push_u16(&mut ks_entries, GROUP_X25519_MLKEM768);
    push_u16(&mut ks_entries, pq_share.len() as u16);
    ks_entries.extend_from_slice(&pq_share);
    // X25519 (0x001d)
    push_u16(&mut ks_entries, GROUP_X25519);
    push_u16(&mut ks_entries, 32);
    ks_entries.extend_from_slice(&x25519);
    let mut ks = Vec::with_capacity(2 + ks_entries.len());
    push_u16(&mut ks, ks_entries.len() as u16);
    ks.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks);

    // Chrome standard extensions before SNI
    push_ext(
        &mut exts,
        0x000a,
        &[
            0x00, 0x0a, 0x4a, 0x4a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        ],
    );
    push_ext(
        &mut exts,
        0x002b,
        &[0x06, 0x6a, 0x6a, 0x03, 0x04, 0x03, 0x03],
    );
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01,
        ],
    );
    push_ext(
        &mut exts,
        0x0010,
        &[
            0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ],
    );
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]); // psk_key_exchange_modes
    push_ext(&mut exts, 0x001b, &[0x02, 0x00, 0x02]); // compress_certificate (brotli)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]); // status_request
    push_ext(&mut exts, 0x0017, &[]); // extended_master_secret
    push_ext(&mut exts, 0xff01, &[0x00]); // renegotiation_info
    push_ext(&mut exts, 0x0023, &[]); // session_ticket
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]); // ec_point_formats

    // Pre-SNI padding extension? No — RFC 7685 places 0x0015 at the end, and we want SNI past 1460 B.
    // Pad via realistic ALPS/GREASE/grease-like extensions or keep key_share + headers pushing SNI > 1460 B:
    // Calculate current wire offset of SNI: record(5)+hs(4)+ver(2)+rand(32)+sid(33)+cs(34)+comp(2)+extlen(2) = 114 B.
    // Currently exts.len() is ~1380 B -> 114 + 1380 = 1494 B (already in packet #2 past 1460 B MSS!).
    let sni_body = build_sni_ext_body(host);
    push_ext(&mut exts, 0x0000, &sni_body);

    // Trailing GREASE extension (0x9a9a)
    push_ext(&mut exts, 0x9a9a, &[0x00]);

    // Pad with RFC 7685 padding extension (0x0015) up to ~1940 bytes total.
    let ciphers: &[u16] = &[
        0x1a1a, // GREASE
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let base_len = 5 + 4 + 2 + 32 + 1 + sid.len() + 2 + ciphers.len() * 2 + 2 + 2 + exts.len();
    if CHROME_PQ_TARGET_LEN > base_len + 4 {
        let pad_body_len = CHROME_PQ_TARGET_LEN - base_len - 4;
        push_ext(&mut exts, 0x0015, &vec![0u8; pad_body_len]);
    }
    let _ = GROUP_SECP256R1;
    wrap_client_hello(random, &sid, ciphers, &exts)
}

fn wrap_client_hello(random: [u8; 32], sid: &[u8], ciphers: &[u16], exts: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64 + sid.len() + ciphers.len() * 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    body.extend_from_slice(&random);
    body.push(sid.len() as u8);
    body.extend_from_slice(sid);
    push_u16(&mut body, (ciphers.len() * 2) as u16);
    for &c in ciphers {
        push_u16(&mut body, c);
    }
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    push_u16(&mut out, rec_len as u16);
    out.push(0x01); // ClientHello
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.push(((hs_len >> 8) & 0xff) as u8);
    out.push((hs_len & 0xff) as u8);
    out.extend_from_slice(&body);
    out
}

/// Fast Stage A probe outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerHelloProbeOutcome {
    /// Valid TLS ServerHello record (`0x16 0x03 ... 0x02`) received in `rtt_ms`.
    ServerHello { rtt_ms: u32 },
    /// Server replied with a fatal TLS Alert (`0x15 ... 0x02`) — strategy broke handshake.
    ServerTlsAlert,
    /// Immediate TCP RST / connection reset or EOF after ClientHello.
    ResetOrEof(String),
    /// Silent drop / read timeout.
    Timeout,
}

/// Sends a raw TLS ClientHello (`ch_bytes`) with `strategy` and checks whether the peer replies
/// with a valid TLS ServerHello record without running full TLS key agreement or HTTP L7.
pub async fn probe_server_hello_only(
    stream: &mut TcpStream,
    ch_bytes: &[u8],
    compat: &LocalCompatProfile,
    strategy: DesyncStrategy,
    timeout: Duration,
) -> ServerHelloProbeOutcome {
    let started = Instant::now();
    if let Err(e) = tokio::time::timeout(
        timeout,
        write_tcp_initial_with_strategy(stream, ch_bytes, compat, Some(strategy)),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "write timeout",
        ))
    }) {
        return if e.kind() == std::io::ErrorKind::TimedOut {
            ServerHelloProbeOutcome::Timeout
        } else {
            ServerHelloProbeOutcome::ResetOrEof(e.to_string())
        };
    }

    let mut buf = [0u8; 256];
    let rem = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(50));
    match tokio::time::timeout(rem, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x02 => {
            ServerHelloProbeOutcome::ServerHello {
                rtt_ms: started.elapsed().as_millis() as u32,
            }
        }
        Ok(Ok(n)) if n >= 7 && buf[0] == 0x15 && buf[5] == 0x02 => {
            ServerHelloProbeOutcome::ServerTlsAlert
        }
        Ok(Ok(0)) => ServerHelloProbeOutcome::ResetOrEof("EOF before ServerHello".to_string()),
        Ok(Ok(_)) => ServerHelloProbeOutcome::ResetOrEof("non-ServerHello TLS reply".to_string()),
        Ok(Err(e)) => ServerHelloProbeOutcome::ResetOrEof(e.to_string()),
        Err(_) => ServerHelloProbeOutcome::Timeout,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::local_compat::{extract_tls_sni_host, find_tls_sni_bounds};

    #[test]
    fn pq_client_hello_matches_chrome_size_and_places_sni_past_first_mss() {
        let pq = build_browser_pq_client_hello("www.youtube.com");
        assert!(
            (1900..=2050).contains(&pq.len()),
            "expected Chrome PQ ClientHello ~1940 B, got {}",
            pq.len()
        );
        assert_eq!(
            extract_tls_sni_host(&pq).as_deref(),
            Some("www.youtube.com")
        );
        let (sni_start, _, _) = find_tls_sni_bounds(&pq[5..]).expect("SNI bounds");
        let wire_sni_start = 5 + sni_start;
        assert!(
            wire_sni_start > 1460,
            "SNI should land in second TCP packet (>1460 B), got offset {wire_sni_start}"
        );

        let short = build_short_client_hello("www.youtube.com");
        assert!(short.len() < 300, "short CH len={}", short.len());
        assert_eq!(
            extract_tls_sni_host(&short).as_deref(),
            Some("www.youtube.com")
        );
    }
}
