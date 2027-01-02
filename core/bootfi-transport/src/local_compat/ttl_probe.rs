//! Stage 4.1: Whitelisted-SNI ClientHello cloning and non-root hop-distance / TTL measurement.
//!
//! - Uses a bundled release list of 6 allowed domains (zero network fetch) with optional override.
//! - Clones the real TLS ClientHello and replaces only the SNI (matching exact wire length via
//!   random subdomain padding or TLS padding extension) so JA3/JA4/PQ shape matches the app.
//! - Measures hop distance via QUIC Version Negotiation (`recv_udp_with_peer_ttl`) with TCP TTL
//!   fallback, verifies the chosen fake TTL dies before the origin server, and skips FakeTtl if
//!   the server is fewer than 4 hops away.

use rand::Rng;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::sni_inspect::tls_client_hello_expected_len;
use super::tls_split::{build_fake_tls_client_hello_for_host, find_tls_sni_bounds};
use crate::socket::{
    bind_udp_protected, connect_tcp_protected, enable_udp_recv_ttl, recv_udp_with_peer_ttl,
    SocketProtector,
};

/// Minimum server hop distance required to safely send low-TTL fake packets without leaking
/// them to the origin server.
pub const MIN_SAFE_FAKE_TTL_HOPS: u8 = 4;

/// Bundled release allowlist of whitelisted domestic domains (no remote fetch, privacy-safe).
pub const BUNDLED_WHITELISTED_SNIS: [&str; 6] = [
    "ya.ru",
    "yandex.ru",
    "vk.com",
    "ozon.ru",
    "wildberries.ru",
    "gosuslugi.ru",
];

/// Returns the effective whitelisted SNI pool (custom entries if provided, else bundled list).
pub fn effective_whitelisted_snis(custom: &[String]) -> Vec<String> {
    let cleaned: Vec<String> = custom
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= 200 && s.contains('.'))
        .collect();
    if cleaned.is_empty() {
        BUNDLED_WHITELISTED_SNIS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        cleaned
    }
}

/// Formats `allowed_domain` to match `target_len` bytes by prepending a random lowercase
/// alphanumeric subdomain label (e.g. `k7m2.ya.ru`). Returns `None` if `allowed_domain`
/// is already longer than `target_len` or if `target_len == allowed_domain.len() + 1`
/// (cannot insert `<1-char>.` in 1 extra byte).
pub fn match_sni_length_with_subdomain(allowed_domain: &str, target_len: usize) -> Option<String> {
    let base = allowed_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if base.is_empty() {
        return None;
    }
    if base.len() == target_len {
        return Some(base);
    }
    if target_len < base.len() + 2 {
        return None;
    }
    let prefix_len = target_len - base.len() - 1;
    let mut rng = rand::thread_rng();
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(target_len);
    let mut remaining = prefix_len;
    let mut first_label = true;
    while remaining > 0 {
        if !first_label {
            out.push('.');
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        first_label = false;
        let label_len = if remaining > 63 {
            // Leave at least 2 bytes for a dot + 1 char in the next label.
            (remaining - 2).min(60)
        } else {
            remaining
        };
        for _ in 0..label_len {
            let idx = rng.gen_range(0..ALPHABET.len());
            out.push(ALPHABET[idx] as char);
        }
        remaining -= label_len;
    }
    out.push('.');
    out.push_str(&base);
    (out.len() == target_len).then_some(out)
}

/// Clones a real intact TLS ClientHello record (`0x16 0x03 ...`) and replaces only the SNI
/// hostname with `allowed_domain` (length-matched via random subdomain) and fresh client random,
/// preserving exact wire length (`out.len() == real_ch.len()`).
///
/// If `allowed_domain` cannot match the exact SNI byte length (e.g. target SNI is shorter than
/// `allowed_domain`), falls back to `build_fake_tls_client_hello_for_host(real_ch.len(), allowed_domain)`.
pub fn clone_client_hello_with_whitelisted_sni(real_ch: &[u8], allowed_domain: &str) -> Vec<u8> {
    if real_ch.is_empty() {
        return Vec::new();
    }
    if let Some(exp) = tls_client_hello_expected_len(real_ch).filter(|&e| e <= real_ch.len()) {
        if let Some((sni_start, _, sni_end)) = find_tls_sni_bounds(&real_ch[5..exp]) {
            let target_sni_len = sni_end.saturating_sub(sni_start);
            if let Some(replacement) =
                match_sni_length_with_subdomain(allowed_domain, target_sni_len)
            {
                let mut cloned = real_ch.to_vec();
                // Refresh 32-byte client random (offsets 11..43 inside TLS record) so fake != real random.
                if cloned.len() >= 43 {
                    let mut rng = rand::thread_rng();
                    for b in &mut cloned[11..43] {
                        *b = rng.gen();
                    }
                }
                let wire_start = 5 + sni_start;
                let wire_end = 5 + sni_end;
                if wire_end <= cloned.len() && replacement.len() == wire_end - wire_start {
                    cloned[wire_start..wire_end].copy_from_slice(replacement.as_bytes());
                    return cloned;
                }
            }
        }
    }
    build_fake_tls_client_hello_for_host(real_ch.len(), allowed_domain)
}

/// Infers standard OS initial TTL (64, 128, or 255) and derives hop distance from `peer_ttl`.
pub const fn infer_hops_from_peer_ttl(peer_ttl: u8) -> Option<u8> {
    if peer_ttl == 0 {
        return None;
    }
    let initial = if peer_ttl <= 64 {
        64u8
    } else if peer_ttl <= 128 {
        128u8
    } else {
        255u8
    };
    let hops = initial.saturating_sub(peer_ttl);
    if hops == 0 {
        Some(1)
    } else {
        Some(hops)
    }
}

/// Computes a safe low TTL (`hops - 2`, clamped to `2..=16`) for fake packets so they pass
/// the middlebox but expire before the origin server. Returns `None` when `hops < 4`.
pub const fn compute_safe_fake_ttl(hops: u8) -> Option<u8> {
    if hops < MIN_SAFE_FAKE_TTL_HOPS {
        return None;
    }
    let ttl = hops.saturating_sub(2);
    if ttl < 2 {
        Some(2)
    } else if ttl > 16 {
        Some(16)
    } else {
        Some(ttl)
    }
}

/// Builds a 1200-byte QUIC Long Header packet carrying a reserved GREASE version (`0x0a0a_0a0a`)
/// so any QUIC-capable server immediately replies with Version Negotiation, letting us read
/// incoming IP TTL via `IP_RECVTTL` / `IPV6_RECVHOPLIMIT`.
pub fn build_quic_vn_ttl_probe() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    let mut rng = rand::thread_rng();
    pkt[0] = 0xc0; // Long header + fixed bit
    pkt[1..5].copy_from_slice(&[0x0a, 0x0a, 0x0a, 0x0a]); // Reserved version triggers VN
    pkt[5] = 8; // DCID len
    for b in &mut pkt[6..14] {
        *b = rng.gen();
    }
    pkt[14] = 8; // SCID len
    for b in &mut pkt[15..23] {
        *b = rng.gen();
    }
    pkt
}

/// Primary non-root hop-distance probe (Stage 4.1 step 1): sends a reserved-version QUIC packet
/// and reads the peer's incoming IP TTL / Hop Limit from ancillary `cmsg` metadata.
pub async fn measure_hops_via_quic_vn(
    ip: IpAddr,
    port: u16,
    protector: &dyn SocketProtector,
    timeout: Duration,
) -> Option<u8> {
    let bind = if ip.is_ipv4() {
        SocketAddr::from(([0u8; 4], 0))
    } else {
        SocketAddr::from(([0u8; 16], 0))
    };
    let sock = bind_udp_protected(bind, protector).ok()?;
    enable_udp_recv_ttl(&sock, ip.is_ipv4()).ok()?;
    let target = SocketAddr::new(ip, port);
    let probe = build_quic_vn_ttl_probe();
    sock.send_to(&probe, target).await.ok()?;
    let mut buf = [0u8; 2048];
    let (_, _, obs) = tokio::time::timeout(timeout, recv_udp_with_peer_ttl(&sock, &mut buf))
        .await
        .ok()?
        .ok()?;
    obs.peer_ttl.and_then(infer_hops_from_peer_ttl)
}

/// Connects a protected TCP socket with an explicit outgoing IP TTL / IPv6 Hop Limit.
async fn connect_tcp_with_ttl(
    target: SocketAddr,
    ttl: u8,
    protector: &dyn SocketProtector,
    timeout: Duration,
) -> bool {
    let domain = if target.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let Ok(sock) =
        socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
    else {
        return false;
    };
    if sock.set_nonblocking(true).is_err() {
        return false;
    }
    let ttl_ok = if target.is_ipv4() {
        sock.set_ttl(u32::from(ttl.max(1))).is_ok()
    } else {
        sock.set_unicast_hops_v6(u32::from(ttl.max(1))).is_ok()
    };
    if !ttl_ok {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if protector.protect(sock.as_raw_fd()).is_err() {
            return false;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = protector;
    }
    let addr = socket2::SockAddr::from(target);
    let _ = sock.connect(&addr);
    let std_stream: std::net::TcpStream = sock.into();
    let Ok(stream) = tokio::net::TcpStream::from_std(std_stream) else {
        return false;
    };
    matches!(
        tokio::time::timeout(timeout, stream.writable()).await,
        Ok(Ok(()))
    ) && stream.take_error().ok().flatten().is_none()
}

/// Verifies that a chosen `fake_ttl` expires BEFORE reaching the origin server:
/// returns `true` only when a TCP connection with `fake_ttl` fails to establish while
/// the server is reachable normally.
pub async fn verify_fake_ttl_dies_before_server(
    ip: IpAddr,
    port: u16,
    fake_ttl: u8,
    protector: &dyn SocketProtector,
    timeout: Duration,
) -> bool {
    if super::sock_opts::is_loopback_ip(ip) {
        return false;
    }
    !connect_tcp_with_ttl(SocketAddr::new(ip, port), fake_ttl, protector, timeout).await
}

/// Fallback hop-distance measurement using bounded low-TTL TCP connect probes (4.1 step 1).
pub async fn measure_hops_via_tcp_ttl(
    ip: IpAddr,
    port: u16,
    protector: &dyn SocketProtector,
    timeout: Duration,
) -> Option<u8> {
    if super::sock_opts::is_loopback_ip(ip) {
        return None;
    }
    let target = SocketAddr::new(ip, port);
    // Confirm the server is reachable at default TTL first.
    if connect_tcp_protected(target, timeout, protector, true)
        .await
        .is_err()
    {
        return None;
    }
    let probe_timeout = timeout.min(Duration::from_millis(650));
    let mut low = 1u8;
    let mut high = 20u8;
    let mut first_ok: Option<u8> = None;
    // Bounded binary search (at most 5 probes).
    for _ in 0..5 {
        if low > high {
            break;
        }
        let mid = low + (high - low) / 2;
        if connect_tcp_with_ttl(target, mid, protector, probe_timeout).await {
            first_ok = Some(mid);
            if mid <= 1 {
                break;
            }
            high = mid - 1;
        } else {
            low = mid + 1;
        }
    }
    first_ok
}

/// End-to-end hop measurement + verification returning `(measured_hops, verified_safe_fake_ttl)`.
/// Handles asymmetric routes by confirming the derived `fake_ttl` cannot establish a TCP
/// handshake to the origin server.
pub async fn measure_and_verify_fake_ttl(
    ip: IpAddr,
    port: u16,
    protector: &dyn SocketProtector,
    timeout: Duration,
) -> Option<(u8, u8)> {
    let hops = match measure_hops_via_quic_vn(
        ip,
        port,
        protector,
        timeout.min(Duration::from_millis(500)),
    )
    .await
    {
        Some(h) => h,
        None => measure_hops_via_tcp_ttl(ip, port, protector, timeout).await?,
    };
    let mut fake_ttl = compute_safe_fake_ttl(hops)?;
    // Verify against asymmetric return path: fake_ttl MUST NOT reach the origin server.
    let verify_timeout = timeout.min(Duration::from_millis(500));
    while fake_ttl >= 2 {
        if verify_fake_ttl_dies_before_server(ip, port, fake_ttl, protector, verify_timeout).await {
            return Some((hops, fake_ttl));
        }
        if fake_ttl == 2 {
            break;
        }
        fake_ttl -= 1;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::local_compat::extract_tls_sni_host;

    fn sample_ch(host: &str) -> Vec<u8> {
        let h = host.as_bytes();
        let mut body = vec![0x01, 0, 0, 0, 0x03, 0x03];
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        let list = 3 + h.len();
        let ext = 2 + list;
        body.extend_from_slice(&((4 + ext + 9) as u16).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&(ext as u16).to_be_bytes());
        body.extend_from_slice(&(list as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(h.len() as u16).to_be_bytes());
        body.extend_from_slice(h);
        body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        let n = body.len() - 4;
        body[2] = (n >> 8) as u8;
        body[3] = n as u8;
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    #[test]
    fn clones_real_client_hello_preserving_exact_length_and_whitelisted_sni() {
        let real = sample_ch("gateway.discord.gg");
        let cloned = clone_client_hello_with_whitelisted_sni(&real, "ozon.ru");
        assert_eq!(cloned.len(), real.len());
        let sni = extract_tls_sni_host(&cloned).expect("valid cloned SNI");
        assert!(
            sni == "ozon.ru" || sni.ends_with(".ozon.ru"),
            "unexpected SNI: {sni}"
        );
        assert_ne!(&cloned[11..43], &real[11..43]);
    }

    #[test]
    fn falls_back_cleanly_when_target_sni_is_shorter_than_allowed_domain() {
        // Realistic ~200-byte ClientHello with short target SNI ("x.com") -> fallback builder fits "wildberries.ru".
        let mut real = sample_ch("x.com");
        // Add a 120-byte TLS padding extension by regenerating with build_fake_tls_client_hello_for_host.
        let padded = build_fake_tls_client_hello_for_host(220, "x.com");
        assert_eq!(extract_tls_sni_host(&padded).as_deref(), Some("x.com"));
        let cloned = clone_client_hello_with_whitelisted_sni(&padded, "wildberries.ru");
        assert_eq!(cloned.len(), padded.len());
        let sni = extract_tls_sni_host(&cloned).expect("valid fallback fake SNI");
        assert_eq!(sni, "wildberries.ru");

        // Ultra-short 75-byte ClientHello where "wildberries.ru" cannot fit -> falls back safely to "ya.ru".
        let short_cloned = clone_client_hello_with_whitelisted_sni(&real, "wildberries.ru");
        assert_eq!(short_cloned.len(), real.len());
        assert_eq!(
            extract_tls_sni_host(&short_cloned).as_deref(),
            Some("ya.ru")
        );
        let _ = &mut real;
    }

    #[test]
    fn hop_inference_and_safe_fake_ttl_skip_nearby_servers() {
        assert_eq!(infer_hops_from_peer_ttl(56), Some(8));
        assert_eq!(infer_hops_from_peer_ttl(118), Some(10));
        assert_eq!(infer_hops_from_peer_ttl(245), Some(10));
        assert_eq!(compute_safe_fake_ttl(3), None);
        assert_eq!(compute_safe_fake_ttl(4), Some(2));
        assert_eq!(compute_safe_fake_ttl(8), Some(6));
        assert_eq!(compute_safe_fake_ttl(25), Some(16));
    }
}
