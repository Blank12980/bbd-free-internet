use crate::error::TransportError;
use rand::RngCore;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Incoming RFC 6455 WebSocket event yielded cancel-safely without triggering writes inside `select!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramWsEvent {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close(Vec<u8>),
    Eof,
}

pub(super) enum WsUpgradeOutcome {
    Upgraded(Vec<u8>),
    RedirectHost(String),
}

pub(super) fn parse_telegram_redirect_host(head: &str) -> Option<String> {
    for line in head.lines() {
        if line.len() >= 9 && line[..9].eq_ignore_ascii_case("location:") {
            let raw = line[9..].trim();
            let without_scheme = if raw
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
            {
                &raw[8..]
            } else if raw
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("wss://"))
            {
                &raw[6..]
            } else if raw
                .get(..7)
                .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            {
                &raw[7..]
            } else {
                continue;
            };
            let authority = without_scheme
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .trim();
            if authority.is_empty()
                || authority.contains('@')
                || authority.contains('\\')
                || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                continue;
            }
            let host = authority
                .split_once(':')
                .map_or(authority, |(h, _)| h)
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if host.ends_with(".web.telegram.org")
                && rustls::pki_types::ServerName::try_from(host.clone()).is_ok()
            {
                return Some(host);
            }
        }
    }
    None
}

pub(super) const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Clean-room FIPS-180-4 SHA-1 used strictly for RFC 6455 `Sec-WebSocket-Accept` verification.
pub(super) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (slot, word) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value for a given base64 `Sec-WebSocket-Key`.
pub fn compute_ws_accept_key(ws_key: &str) -> String {
    use base64::Engine as _;
    let concat = format!("{}{}", ws_key.trim(), WS_ACCEPT_GUID);
    let digest = sha1_digest(concat.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Validates RFC 6455 `101 Switching Protocols` headers (`Upgrade`, `Connection`, `Sec-WebSocket-Accept`)
/// to reject forged HTTP/80 captive portals and ISP block pages.
pub fn verify_ws_upgrade_headers(head: &str, expected_accept: &str) -> bool {
    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_ok = false;

    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower_name = name.trim().to_ascii_lowercase();
        let trimmed_val = value.trim();
        match lower_name.as_str() {
            "upgrade" => {
                if trimmed_val.to_ascii_lowercase().contains("websocket") {
                    has_upgrade = true;
                }
            }
            "connection" => {
                if trimmed_val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_connection = true;
                }
            }
            "sec-websocket-accept" if trimmed_val == expected_accept => {
                accept_ok = true;
            }
            _ => {}
        }
    }

    has_upgrade && has_connection && accept_ok
}

pub(super) async fn send_ws_upgrade_handshake_with_opts<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    include_telegram_origin: bool,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use base64::Engine as _;
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let expected_accept = compute_ws_accept_key(&ws_key);

    let extra_hdr = match target_domain_hdr {
        Some(dst) => format!("X-Target-Host: {dst}\r\n"),
        None => String::new(),
    };
    let origin_hdr = if include_telegram_origin {
        "Origin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36\r\n"
    } else {
        ""
    };
    let req = format!(
        "GET {request_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: binary\r\n\
         {origin_hdr}\
         {extra_hdr}\r\n"
    );

    let deadline = tokio::time::Instant::now() + timeout;
    let rem_write = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_write.is_zero() {
        return Err(TransportError::Timeout(
            "WS upgrade timed out before write".to_string(),
        ));
    }
    tokio::time::timeout(rem_write, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| TransportError::Timeout("WS upgrade write timed out".to_string()))??;
    let rem_flush = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_flush.is_zero() {
        return Err(TransportError::Timeout(
            "WS upgrade timed out before flush".to_string(),
        ));
    }
    tokio::time::timeout(rem_flush, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("WS upgrade flush timed out".to_string()))??;

    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let split_pos = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= 8192 {
            return Err(TransportError::Protocol(
                "WS upgrade response header too large".to_string(),
            ));
        }
        let rem_read = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem_read.is_zero() {
            return Err(TransportError::Timeout(
                "WS upgrade read timed out".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem_read, stream.read(&mut tmp))
            .await
            .map_err(|_| TransportError::Timeout("WS upgrade read timed out".to_string()))??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF before WS upgrade completion".to_string(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 101 {
        if !verify_ws_upgrade_headers(&head, &expected_accept) {
            return Err(TransportError::Protocol(
                "Invalid WebSocket 101 Sec-WebSocket-Accept or Upgrade headers".to_string(),
            ));
        }
        return Ok(WsUpgradeOutcome::Upgraded(raw[split_pos + 4..].to_vec()));
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        if let Some(redir_host) = parse_telegram_redirect_host(&head) {
            return Ok(WsUpgradeOutcome::RedirectHost(redir_host));
        }
    }
    Err(TransportError::Protocol(format!(
        "Telegram WS handshake returned HTTP {status}"
    )))
}

pub(super) async fn send_ws_upgrade_handshake_with_path<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_ws_upgrade_handshake_with_opts(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        true,
        timeout,
    )
    .await
}

pub(super) async fn send_ws_upgrade_handshake<S>(
    tls: &mut crate::TlsStream<S>,
    domain: &str,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_ws_upgrade_handshake_with_opts(tls, domain, "/apiws", None, true, timeout).await
}

/// Probes a minimal RFC 6455 WebSocket upgrade without sending `Origin: https://web.telegram.org`.
pub async fn probe_telegram_ws_upgrade_minimal<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match send_ws_upgrade_handshake_with_opts(
        stream,
        host_header,
        request_path,
        None,
        false,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(_) => Ok(()),
        WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
            "Telegram WS redirected to {host}"
        ))),
    }
}

pub(super) fn build_ws_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut frame = Vec::with_capacity(14 + len);
    frame.push(0x80 | (opcode & 0x0f));

    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }

    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    frame.extend_from_slice(&mask);

    let payload_start = frame.len();
    frame.extend_from_slice(data);
    for (idx, byte) in frame[payload_start..].iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
    frame
}

pub(super) fn try_pop_ws_event(
    read_buf: &mut Vec<u8>,
    frag_buf: &mut Vec<u8>,
    expecting_cont: &mut bool,
) -> io::Result<Option<TelegramWsEvent>> {
    loop {
        if read_buf.len() < 2 {
            return Ok(None);
        }

        let b0 = read_buf[0];
        let b1 = read_buf[1];
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let len_code = b1 & 0x7f;

        let mut hdr_len = 2usize;
        let payload_len = match len_code {
            0..=125 => len_code as usize,
            126 => {
                if read_buf.len() < 4 {
                    return Ok(None);
                }
                hdr_len = 4;
                u16::from_be_bytes([read_buf[2], read_buf[3]]) as usize
            }
            _ => {
                if read_buf.len() < 10 {
                    return Ok(None);
                }
                hdr_len = 10;
                let payload_len_u64 = u64::from_be_bytes([
                    read_buf[2],
                    read_buf[3],
                    read_buf[4],
                    read_buf[5],
                    read_buf[6],
                    read_buf[7],
                    read_buf[8],
                    read_buf[9],
                ]);
                if payload_len_u64 > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS frame exceeds 8 MiB bound",
                    ));
                }
                payload_len_u64 as usize
            }
        };
        if payload_len > 8 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS frame exceeds 8 MiB bound",
            ));
        }

        if opcode >= 0x08 && (payload_len > 125 || !fin) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS control frame must be unfragmented and <= 125 bytes",
            ));
        }
        let mask_offset = hdr_len;
        if masked {
            hdr_len += 4;
        }
        if read_buf.len() < hdr_len + payload_len {
            return Ok(None);
        }

        let mut payload = read_buf[hdr_len..hdr_len + payload_len].to_vec();
        if masked {
            let mut m = [0u8; 4];
            m.copy_from_slice(&read_buf[mask_offset..mask_offset + 4]);
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= m[i & 3];
            }
        }
        read_buf.drain(..hdr_len + payload_len);

        match opcode {
            0x08 => return Ok(Some(TelegramWsEvent::Close(payload))),
            0x09 => return Ok(Some(TelegramWsEvent::Ping(payload))),
            0x0a => continue,
            0x01 | 0x02 => {
                if *expecting_cont {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected WS data frame while expecting continuation",
                    ));
                }
                if frag_buf.len().saturating_add(payload.len()) > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS fragmented message exceeds 8 MiB bound",
                    ));
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    *expecting_cont = false;
                    return Ok(Some(TelegramWsEvent::Binary(std::mem::take(frag_buf))));
                }
                *expecting_cont = true;
            }
            0x00 if *expecting_cont => {
                if frag_buf.len().saturating_add(payload.len()) > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS fragmented message exceeds 8 MiB bound",
                    ));
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    *expecting_cont = false;
                    return Ok(Some(TelegramWsEvent::Binary(std::mem::take(frag_buf))));
                }
            }
            0x00 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsolicited WS continuation frame",
                ));
            }
            _ => continue,
        }
    }
}

pub(super) async fn read_ws_event_from<S>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    frag_buf: &mut Vec<u8>,
    expecting_cont: &mut bool,
) -> io::Result<TelegramWsEvent>
where
    S: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(ev) = try_pop_ws_event(read_buf, frag_buf, expecting_cont)? {
            return Ok(ev);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if *expecting_cont || !frag_buf.is_empty() {
                *expecting_cont = false;
                frag_buf.clear();
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside fragmented WS message",
                ));
            }
            return Ok(TelegramWsEvent::Eof);
        }
        read_buf.extend_from_slice(&tmp[..n]);
    }
}
