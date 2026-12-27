use crate::error::TransportError;
use crate::local_compat::DesyncFirstWriteStream;
use crate::socket::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, SmartDnsProtocol, SmartDnsProvider};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::wire::{build_dns_query, extract_dns_answers, parse_dns_question};

pub(super) const MAX_DOH_RESPONSE_BYTES: u64 = 65_536;

/// Resolves a raw DNS wire query over protected UDP.
pub async fn resolve_dns_udp(
    server: SocketAddr,
    query: &[u8],
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let bind_ip = if server.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let sock = bind_udp_protected(SocketAddr::new(bind_ip, 0), protector)?;
    sock.connect(server).await?;
    sock.send(query).await?;
    let expected_id = if query.len() >= 2 {
        Some([query[0], query[1]])
    } else {
        None
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 4096];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "UDP DNS query timed out".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout("UDP DNS query timed out".to_string()))??;
        if n < 12 {
            continue;
        }
        if (buf[2] & 0x80) == 0 {
            continue;
        }
        if let Some(id) = expected_id {
            if buf[0..2] != id {
                continue;
            }
        }
        buf.truncate(n);
        return Ok(buf);
    }
}

pub(super) fn validate_dns_wire_response(query: &[u8], resp: &[u8]) -> Result<(), TransportError> {
    if resp.len() < 12 {
        return Err(TransportError::Protocol(
            "DNS response shorter than 12-byte header".to_string(),
        ));
    }
    if (resp[2] & 0x80) == 0 {
        return Err(TransportError::Protocol(
            "DNS payload missing QR response flag".to_string(),
        ));
    }
    if query.len() >= 2 && resp[0..2] != query[0..2] {
        return Err(TransportError::Protocol(
            "DNS response transaction ID mismatch".to_string(),
        ));
    }
    if query.len() >= 12 {
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
        if qdcount != 1 {
            return Err(TransportError::Protocol(format!(
                "DNS response unexpected QDCOUNT={qdcount}"
            )));
        }
        if let Some((_, q_name, q_type)) = parse_dns_question(query) {
            match parse_dns_question(resp) {
                Some((_, r_name, r_type))
                    if r_type == q_type && r_name.eq_ignore_ascii_case(&q_name) => {}
                _ => {
                    return Err(TransportError::Protocol(
                        "DNS response question section mismatch".to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn parse_doh_http_response(raw: &[u8], query: &[u8]) -> Result<Vec<u8>, TransportError> {
    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(TransportError::Protocol(
            "malformed DoH HTTP response".to_string(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..=299).contains(&status) {
        return Err(TransportError::Protocol(format!(
            "DoH HTTP status {status}"
        )));
    }
    let body = &raw[split_pos + 4..];
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let wire = if is_chunked {
        decode_http_chunked_body(body)?
    } else if let Some(content_len) = head.lines().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            val.trim().parse::<usize>().ok()
        } else {
            None
        }
    }) {
        if body.len() < content_len {
            return Err(TransportError::Protocol(format!(
                "truncated DoH HTTP body ({} < {content_len})",
                body.len()
            )));
        }
        body[..content_len].to_vec()
    } else {
        body.to_vec()
    };
    validate_dns_wire_response(query, &wire)?;
    Ok(wire)
}

/// Resolves a length-prefixed RFC 1035 TCP DNS query over any connected stream.
pub async fn resolve_dns_tcp_over_stream<S>(
    stream: &mut S,
    query: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if query.len() > usize::from(u16::MAX) {
        return Err(TransportError::InvalidConfig(
            "TCP/DoT DNS query exceeds 65535 bytes".to_string(),
        ));
    }
    let len_prefix = (query.len() as u16).to_be_bytes();
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len_prefix);
    framed.extend_from_slice(query);

    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("TCP/DoT DNS write timed out".to_string()))??;

    let mut resp_len_b = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp_len_b))
        .await
        .map_err(|_| TransportError::Timeout("TCP/DoT DNS length read timed out".to_string()))??;

    let resp_len = u16::from_be_bytes(resp_len_b) as usize;
    if resp_len > 16_384 {
        return Err(TransportError::Protocol(
            "TCP/DoT DNS response exceeded 16 KiB".to_string(),
        ));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| TransportError::Timeout("TCP/DoT DNS body read timed out".to_string()))??;
    validate_dns_wire_response(query, &resp)?;
    Ok(resp)
}

/// Resolves a raw DNS wire query over verified DNS-over-TLS (`RFC 7858`) on top of an existing stream (e.g. proxy tunnel).
pub async fn resolve_dns_dot_over_stream<S>(
    stream: S,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tls = connect_tls_stream(stream, sni_host, tls_profile, timeout).await?;
    resolve_dns_tcp_over_stream(&mut tls, query, timeout).await
}

/// Resolves a raw DNS wire query over verified DNS-over-TLS (`RFC 7858`).
pub async fn resolve_dns_dot(
    server: SocketAddr,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    resolve_dns_dot_over_stream(tcp, sni_host, query, tls_profile, timeout).await
}

/// Decodes a `Transfer-Encoding: chunked` HTTP body safely.
pub fn decode_http_chunked_body(body: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(TransportError::Protocol(
                "truncated chunked HTTP size line".to_string(),
            ));
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf])
            .map_err(|_| TransportError::Protocol("invalid UTF-8 chunk size".to_string()))?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| TransportError::Protocol("invalid hex chunk size".to_string()))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| TransportError::Protocol("HTTP chunk size overflow".to_string()))?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| TransportError::Protocol("HTTP chunk size overflow".to_string()))?;
        if next_pos > body.len() || &body[chunk_end..next_pos] != b"\r\n" {
            return Err(TransportError::Protocol(
                "malformed HTTP chunked payload".to_string(),
            ));
        }
        out.extend_from_slice(&body[pos..chunk_end]);
        pos = next_pos;
    }
    Err(TransportError::Protocol(
        "missing terminating zero chunk in HTTP response".to_string(),
    ))
}

/// Resolves a raw DNS wire query over verified DNS-over-HTTPS POST (`RFC 8484`) on top of an existing stream.
pub async fn resolve_dns_doh_over_stream<S>(
    stream: S,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if host_header
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidConfig(
            "DoH host_header or path contains invalid whitespace/control characters".to_string(),
        ));
    }
    let sni = if let Some(rest) = host_header.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_header)
    } else {
        host_header.split(':').next().unwrap_or(host_header)
    };
    let mut tls = connect_tls_stream(stream, sni, tls_profile, timeout).await?;

    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    let mut full = Vec::with_capacity(req_head.len() + query.len());
    full.extend_from_slice(req_head.as_bytes());
    full.extend_from_slice(query);

    tokio::time::timeout(timeout, async {
        tls.write_all(&full).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("DoH write timed out".to_string()))??;

    let mut raw = Vec::with_capacity(4096);
    tokio::time::timeout(
        timeout,
        tls.take(MAX_DOH_RESPONSE_BYTES).read_to_end(&mut raw),
    )
    .await
    .map_err(|_| TransportError::Timeout("DoH response timed out".to_string()))??;

    parse_doh_http_response(&raw, query)
}

/// Resolves a raw DNS wire query over verified DNS-over-HTTPS POST (`RFC 8484`).
pub async fn resolve_dns_doh(
    server: SocketAddr,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    resolve_dns_doh_over_stream(tcp, host_header, path, query, tls_profile, timeout).await
}

/// Input parameters for `resolve_dns_doh_desync`.
pub struct DohDesyncQuery<'a> {
    pub server: SocketAddr,
    pub host_header: &'a str,
    pub path: &'a str,
    pub query: &'a [u8],
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub timeout: Duration,
}

/// Resolves a raw DNS wire query over DoH while applying local TLS ClientHello desync on connect.
pub async fn resolve_dns_doh_desync(
    req: DohDesyncQuery<'_>,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let DohDesyncQuery {
        server,
        host_header,
        path,
        query,
        tls_profile,
        compat,
        timeout,
    } = req;
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    let desync = DesyncFirstWriteStream::new(tcp, compat.clone());
    resolve_dns_doh_over_stream(desync, host_header, path, query, tls_profile, timeout).await
}

/// Resolves a raw DNS wire query via DoH, automatically retrying with TLS ClientHello split desync if plain DoH fails.
pub async fn resolve_dns_doh_with_desync_fallback(
    server: SocketAddr,
    host_header: &str,
    path: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    match resolve_dns_doh(
        server,
        host_header,
        path,
        query,
        tls_profile,
        timeout,
        protector,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(e @ TransportError::TlsCert(_)) => Err(e),
        Err(_) => {
            let compat = LocalCompatProfile {
                tcp_split_pos: Some(2),
                tls_record_split: true,
                ..Default::default()
            };
            resolve_dns_doh_desync(
                DohDesyncQuery {
                    server,
                    host_header,
                    path,
                    query,
                    tls_profile,
                    compat: &compat,
                    timeout,
                },
                protector,
            )
            .await
        }
    }
}

/// Resolves a raw DNS wire query over DoT while applying local TLS ClientHello desync on connect.
pub async fn resolve_dns_dot_desync(
    server: SocketAddr,
    sni_host: &str,
    query: &[u8],
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
    let desync = DesyncFirstWriteStream::new(tcp, compat.clone());
    resolve_dns_dot_over_stream(desync, sni_host, query, tls_profile, timeout).await
}

/// Resolves `provider.host` using preconfigured bootstrap IPs, clean DoH bootstrap servers, or OS fallback.
pub async fn resolve_smart_dns_addrs(
    provider: &SmartDnsProvider,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Vec<SocketAddr> {
    resolve_smart_dns_addrs_with_policy(
        provider,
        bootstrap_doh,
        tls_profile,
        timeout,
        protector,
        false,
    )
    .await
}

pub async fn resolve_smart_dns_addrs_with_policy(
    provider: &SmartDnsProvider,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
    allow_os_fallback: bool,
) -> Vec<SocketAddr> {
    let mut addrs = Vec::with_capacity(4);
    for raw_ip in &provider.bootstrap_ips {
        if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
            if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4()) {
                let sa = SocketAddr::new(ip, provider.port);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
    }
    if let Ok(ip) = provider.host.trim().parse::<IpAddr>() {
        if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4()) {
            let sa = SocketAddr::new(ip, provider.port);
            if !addrs.contains(&sa) {
                addrs.push(sa);
            }
        }
        return addrs;
    }
    if addrs.is_empty() {
        for &(doh_addr, doh_host, doh_path) in bootstrap_doh {
            let tx_id: u16 = rand::random();
            if let Ok(q) = build_dns_query(tx_id, &provider.host, 1) {
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    doh_addr,
                    doh_host,
                    doh_path,
                    &q,
                    tls_profile,
                    timeout.min(Duration::from_millis(1200)),
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && (!provider.prefer_ipv4 || ip.is_ipv4())
                            {
                                let sa = SocketAddr::new(ip, provider.port);
                                if !addrs.contains(&sa) {
                                    addrs.push(sa);
                                }
                            }
                        }
                    }
                }
            }
            if !addrs.is_empty() {
                break;
            }
        }
    }
    if addrs.is_empty() && allow_os_fallback {
        if let Ok(Ok(sys)) = tokio::time::timeout(
            timeout.min(Duration::from_millis(1200)),
            tokio::net::lookup_host((provider.host.as_str(), provider.port)),
        )
        .await
        {
            for sa in sys {
                if !is_private_or_lan_ip(sa.ip())
                    && (!provider.prefer_ipv4 || sa.is_ipv4())
                    && !addrs.contains(&sa)
                {
                    addrs.push(sa);
                }
            }
        }
    }
    addrs
}

/// Queries a `SmartDnsProvider` (DoH or DoT), retrying with local TLS desync if ISP DPI interferes,
/// while strictly aborting on `TlsCert` MITM errors.
pub async fn resolve_dns_via_smart_provider(
    provider: &SmartDnsProvider,
    query: &[u8],
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(Vec<u8>, SocketAddr), TransportError> {
    let addrs =
        resolve_smart_dns_addrs(provider, bootstrap_doh, tls_profile, timeout, protector).await;
    if addrs.is_empty() {
        return Err(TransportError::InvalidConfig(format!(
            "Smart DNS '{}' resolved no usable IP",
            provider.host
        )));
    }
    let mut last_err = TransportError::Protocol("Smart DNS unreachable".to_string());
    let path = if provider.path.trim().is_empty() {
        "/dns-query"
    } else {
        provider.path.as_str()
    };

    for addr in addrs.into_iter().take(2) {
        match provider.protocol {
            SmartDnsProtocol::Doh => {
                let mut paths_to_try = vec![path];
                if path != "/" {
                    paths_to_try.push("/");
                }
                for try_path in paths_to_try {
                    match resolve_dns_doh(
                        addr,
                        &provider.host,
                        try_path,
                        query,
                        tls_profile,
                        timeout,
                        protector,
                    )
                    .await
                    {
                        Ok(resp) => return Ok((resp, addr)),
                        Err(e @ TransportError::TlsCert(_)) => return Err(e),
                        Err(e) => {
                            let is_404_405 = matches!(
                                &e,
                                TransportError::Protocol(msg)
                                    if msg.contains("404") || msg.contains("405")
                            );
                            last_err = e;
                            if is_404_405 && try_path != "/" {
                                continue;
                            }
                            match resolve_dns_doh_desync(
                                DohDesyncQuery {
                                    server: addr,
                                    host_header: &provider.host,
                                    path: try_path,
                                    query,
                                    tls_profile,
                                    compat,
                                    timeout,
                                },
                                protector,
                            )
                            .await
                            {
                                Ok(resp) => return Ok((resp, addr)),
                                Err(e2 @ TransportError::TlsCert(_)) => return Err(e2),
                                Err(e2) => last_err = e2,
                            }
                        }
                    }
                }
            }
            SmartDnsProtocol::Dot => {
                match resolve_dns_dot(addr, &provider.host, query, tls_profile, timeout, protector)
                    .await
                {
                    Ok(resp) => return Ok((resp, addr)),
                    Err(e @ TransportError::TlsCert(_)) => return Err(e),
                    Err(_e) => {
                        match resolve_dns_dot_desync(
                            addr,
                            &provider.host,
                            query,
                            tls_profile,
                            compat,
                            timeout,
                            protector,
                        )
                        .await
                        {
                            Ok(resp) => return Ok((resp, addr)),
                            Err(e2 @ TransportError::TlsCert(_)) => return Err(e2),
                            Err(e2) => last_err = e2,
                        }
                    }
                }
            }
        }
    }
    Err(last_err)
}
