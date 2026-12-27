use crate::socket::{connect_tcp_protected, SharedProtector, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::doh::{resolve_target_ip, WorkingDoh};
use super::targets::BODY_PROBE_CAP_BYTES;

/// Extracts a lowercase normalized redirect hostname from an absolute or protocol-relative
/// `Location` value. Returns `None` for invalid values, `userinfo@` bypass attempts, or
/// malformed authority strings. Single-slash relative paths are handled by callers.
pub(super) fn extract_redirect_host(location: &str) -> Option<String> {
    let trimmed = location.trim();
    let rest = if trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        trimmed.strip_prefix("//")?
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split_once(']')?.0
    } else {
        authority.split_once(':').map_or(authority, |(h, _)| h)
    };
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

pub(super) fn is_registrable_domain_match(expected_host: &str, redir_host: &str) -> bool {
    let expected_lower = expected_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let expected_root = expected_lower
        .strip_prefix("www.")
        .unwrap_or(&expected_lower);
    if expected_root.is_empty() {
        return false;
    }
    redir_host == expected_root || redir_host.ends_with(&format!(".{expected_root}"))
}

/// Parses an HTTP/80 response header prefix and detects ISP DPI block redirects.
pub fn classify_http80_response(raw: &str, expected_host: &str) -> (Option<u16>, bool) {
    let mut lines = raw.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());

    let mut redirect_suspected = false;
    if let Some(code) = status {
        if (300..=399).contains(&code) {
            for line in lines {
                if line.len() >= 9 && line[..9].eq_ignore_ascii_case("location:") {
                    let target = line[9..].trim();
                    if target.starts_with('/') && !target.starts_with("//") {
                        continue;
                    }
                    match extract_redirect_host(target) {
                        Some(rh) if is_registrable_domain_match(expected_host, &rh) => {}
                        _ => redirect_suspected = true,
                    }
                }
            }
        }
    }
    (status, redirect_suspected)
}

/// A protected Initial for wire-format checks. Network probes supply the real server name.
pub fn build_minimal_quic_initial() -> Vec<u8> {
    crate::quic_probe::sample_initial().unwrap_or_else(|| {
        tracing::warn!("Cannot construct diagnostic QUIC Initial");
        Vec::new()
    })
}

/// Performs a lightweight HTTP/80 HEAD probe to catch clear-text DPI RSTs or block-page redirects.
pub(super) async fn probe_http80(
    ip: IpAddr,
    host: &str,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> (Option<u16>, bool) {
    let Ok(mut tcp) =
        connect_tcp_protected(SocketAddr::new(ip, 80), timeout, protector, true).await
    else {
        return (None, false);
    };
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tcp.write_all(req.as_bytes()).await?;
            tcp.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return (None, false);
    }
    let mut buf = [0u8; 1024];
    let n = match tokio::time::timeout(timeout, tcp.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        Ok(Ok(_)) | Ok(Err(_)) => return (None, true),
        Err(_) => return (None, false),
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    classify_http80_response(&head, host)
}

/// Evaluates whether an HTTP/TLS body probe has received a complete response (even < 20 KB,
/// e.g. `Content-Length: 0` or `404`), transferred `cap_bytes`, or suffered a truncated stall.
pub fn evaluate_http_body_probe_completion(
    raw: &[u8],
    cap_bytes: usize,
    eof_or_close_without_notify: bool,
) -> Option<bool> {
    if raw.len() >= cap_bytes {
        return Some(true);
    }
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&raw[..hdr_end]);
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in head.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("content-length:") {
                if let Ok(len) = rest.trim().parse::<usize>() {
                    content_length = Some(len);
                }
            } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                is_chunked = true;
            }
        }
        let body = &raw[hdr_end + 4..];
        if content_length.is_some_and(|cl| body.len() >= cl) {
            return Some(true);
        }
        if is_chunked && (body.starts_with(b"0\r\n\r\n") || body.ends_with(b"\r\n0\r\n\r\n")) {
            return Some(true);
        }
        if eof_or_close_without_notify {
            if let Some(cl) = content_length {
                return Some(body.len() >= cl);
            }
            if is_chunked {
                return Some(false);
            }
            return Some(!raw.is_empty());
        }
    } else if eof_or_close_without_notify {
        return Some(false);
    }
    None
}

/// Probes whether an established TLS stream can transfer >16–20 KB (or finish its HTTP response)
/// cleanly without stalling or resetting mid-body.
pub async fn probe_tls_body_20kb<S>(
    tls: &mut crate::TlsStream<S>,
    host: &str,
    timeout: Duration,
) -> (bool, u32)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req = crate::diag_l7::build_l7_http_get_request(host, "/");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return (false, 0);
    }

    let mut raw = Vec::with_capacity(BODY_PROBE_CAP_BYTES.min(24_576));
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(done) = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, false) {
            return (done, ((raw.len() + 512) / 1024) as u32);
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return (false, (raw.len() / 1024) as u32);
        }
        match tokio::time::timeout(rem, tls.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let ok = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, true)
                    == Some(true);
                let kb = if ok {
                    ((raw.len() + 512) / 1024) as u32
                } else {
                    (raw.len() / 1024) as u32
                };
                return (ok, kb);
            }
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                let ok = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, true)
                    == Some(true);
                let kb = if ok {
                    ((raw.len() + 512) / 1024) as u32
                } else {
                    (raw.len() / 1024) as u32
                };
                return (ok, kb);
            }
            Ok(Err(_)) | Err(_) => return (false, (raw.len() / 1024) as u32),
        }
    }
}

pub(super) fn is_same_registrable_redirect(expected_host: &str, location: &str) -> bool {
    let trimmed = location.trim();
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return true;
    }
    let Some(redir_host) = extract_redirect_host(trimmed) else {
        return false;
    };
    if is_registrable_domain_match(expected_host, &redir_host) {
        return true;
    }
    let expected_lower = expected_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let expected_root = expected_lower
        .strip_prefix("www.")
        .unwrap_or(&expected_lower);
    expected_root == "ya.ru" && (redir_host == "yandex.ru" || redir_host.ends_with(".yandex.ru"))
}

pub(super) fn validate_base_http_head(raw: &str, host: &str, expected_statuses: &[u16]) -> bool {
    let mut lines = raw.lines();
    let Some(status) = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
    else {
        return false;
    };
    if !expected_statuses.contains(&status) {
        return false;
    }
    if (300..=399).contains(&status) {
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    return is_same_registrable_redirect(host, v);
                }
            }
        }
        return false;
    }
    true
}

pub(super) async fn probe_base_host_with_path(
    host: &str,
    path: &str,
    expected_statuses: &[u16],
    doh_list: &[WorkingDoh],
    timeout: Duration,
    protector: &SharedProtector,
) -> bool {
    let (ip_opt, _, _) = resolve_target_ip(host, 443, doh_list, timeout, protector).await;
    let Some(ip) = ip_opt else {
        return false;
    };
    let Ok(tcp) =
        connect_tcp_protected(SocketAddr::new(ip, 443), timeout, protector.as_ref(), true).await
    else {
        return false;
    };
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let Ok(mut tls) = connect_tls_stream(tcp, host, &tls_profile, timeout).await else {
        return false;
    };
    let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut raw = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    while raw.len() < 2048 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return false;
        }
        match tokio::time::timeout(rem, tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            _ => return false,
        }
    }
    if raw.is_empty() {
        return false;
    }
    let head = String::from_utf8_lossy(&raw);
    validate_base_http_head(&head, host, expected_statuses)
}
