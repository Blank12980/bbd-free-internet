use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, is_cloudflare_ip, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh};
use crate::error::TransportError;
use crate::local_compat::{resolve_strategy, DesyncFirstWriteStream, DesyncStrategy};
use crate::socket::{connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use base64::Engine as _;
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, TcpDesyncMode, WssRelayConfig};
use rand::RngCore;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const MAX_WS_FRAME_CHUNK: usize = 32_768;
const MAX_WS_INCOMING_FRAME: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWssRelayUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub base_query: Option<String>,
    pub use_tls: bool,
}

/// Returns true only for loopback addresses when compiled with `test` or `test-loopback`.
#[inline]
pub(crate) fn allow_test_loopback(ip: IpAddr) -> bool {
    cfg!(any(test, feature = "test-loopback")) && ip.is_loopback()
}

/// Parses a `wss://` or `https://` relay endpoint URL into host, port, and normalized base path.
pub fn parse_wss_relay_url(raw: &str) -> Result<ParsedWssRelayUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(TransportError::InvalidConfig(
            "empty or malformed WSS relay URL".to_string(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, 80u16, r)
    } else {
        return Err(TransportError::InvalidConfig(
            "WSS relay URL must start with wss:// or https://".to_string(),
        ));
    };

    let (authority, path_raw) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/tunnel"),
    };
    let (host, port) = parse_authority(authority, default_port)?;
    if !use_tls {
        let is_test_loop = host.parse::<IpAddr>().is_ok_and(allow_test_loopback);
        if !is_test_loop {
            return Err(TransportError::InvalidConfig(
                "plaintext ws:// relay URLs are forbidden outside loopback tests".to_string(),
            ));
        }
    }
    let no_frag = path_raw.split('#').next().unwrap_or(path_raw);
    let (path_clean, base_query) = match no_frag.split_once('?') {
        Some((p, q)) => {
            let qt = q.trim();
            let norm_p = if p.is_empty() { "/tunnel" } else { p };
            (norm_p, (!qt.is_empty()).then(|| qt.to_string()))
        }
        None => (no_frag, None),
    };
    let base_path = if path_clean.is_empty() || path_clean == "/" {
        "/tunnel".to_string()
    } else {
        path_clean.to_string()
    };

    Ok(ParsedWssRelayUrl {
        host,
        port,
        base_path,
        base_query,
        use_tls,
    })
}

pub(crate) fn parse_authority(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), TransportError> {
    if authority.is_empty() {
        return Err(TransportError::InvalidConfig(
            "missing WSS relay host".to_string(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(TransportError::InvalidConfig(
                "unclosed IPv6 host in WSS relay URL".to_string(),
            ));
        };
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok().filter(|&n| n > 0).ok_or_else(|| {
                TransportError::InvalidConfig("invalid WSS relay port".to_string())
            })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(TransportError::InvalidConfig(
                "invalid authority tail in WSS relay URL".to_string(),
            ));
        };
        return Ok((host, port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    TransportError::InvalidConfig("invalid WSS relay port".to_string())
                })?;
            return Ok((host.to_string(), port));
        }
    }
    Ok((authority.to_string(), default_port))
}

pub(crate) fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn build_wss_tunnel_request_path(
    base_path: &str,
    target_host: &str,
    target_port: u16,
) -> String {
    build_wss_tunnel_request_path_with_query(base_path, None, target_host, target_port)
}

pub fn build_wss_tunnel_request_path_with_query(
    base_path: &str,
    base_query: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> String {
    let clean_base = if base_path.starts_with('/') {
        base_path
    } else {
        "/tunnel"
    };
    let enc_dst = encode_query_component(target_host);
    match base_query.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => format!("{clean_base}?{q}&dst={enc_dst}&port={target_port}"),
        None => format!("{clean_base}?dst={enc_dst}&port={target_port}"),
    }
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    let len = payload.len();
    let header_len = if len <= 125 {
        6
    } else if len <= 65_535 {
        8
    } else {
        14
    };
    let mut frame = Vec::with_capacity(header_len + len);
    frame.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (idx, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[idx & 3]);
    }
    frame
}

enum DecodeFrameResult {
    NeedMore,
    Eof,
    Payload {
        opcode: u8,
        data: Vec<u8>,
        consumed: usize,
    },
    ProtocolError,
}

fn try_decode_ws_server_frame(buf: &[u8]) -> DecodeFrameResult {
    if buf.len() < 2 {
        return DecodeFrameResult::NeedMore;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let mut pos = 2usize;
    let payload_len: usize = match b1 & 0x7f {
        126 => {
            if buf.len() < 4 {
                return DecodeFrameResult::NeedMore;
            }
            pos = 4;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        }
        127 => {
            if buf.len() < 10 {
                return DecodeFrameResult::NeedMore;
            }
            pos = 10;
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if raw_len > MAX_WS_INCOMING_FRAME as u64 {
                return DecodeFrameResult::ProtocolError;
            }
            raw_len as usize
        }
        small => small as usize,
    };

    if payload_len > MAX_WS_INCOMING_FRAME || (opcode >= 0x8 && (!fin || payload_len > 125)) {
        return DecodeFrameResult::ProtocolError;
    }

    let mask_offset = if masked { 4 } else { 0 };
    let total = pos + mask_offset + payload_len;
    if buf.len() < total {
        return DecodeFrameResult::NeedMore;
    }

    let mut data = buf[pos + mask_offset..total].to_vec();
    if masked {
        let mask = &buf[pos..pos + 4];
        for (idx, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }

    if opcode == 0x8 {
        return DecodeFrameResult::Eof;
    }

    DecodeFrameResult::Payload {
        opcode,
        data,
        consumed: total,
    }
}

/// AsyncRead + AsyncWrite bidirectional RFC 6455 Binary WebSocket tunnel stream.
pub struct WssTcpTunnelStream<S> {
    inner: S,
    read_raw: Vec<u8>,
    read_decoded: VecDeque<u8>,
    read_eof: bool,
    read_err: Option<io::Error>,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_waker: Option<std::task::Waker>,
    pending_app_bytes: usize,
    close_sent: bool,
}

impl<S> WssTcpTunnelStream<S> {
    pub fn new(inner: S, leftover_rx: Vec<u8>) -> Self {
        let mut s = Self {
            inner,
            read_raw: leftover_rx,
            read_decoded: VecDeque::new(),
            read_eof: false,
            read_err: None,
            write_buf: Vec::new(),
            write_pos: 0,
            write_waker: None,
            pending_app_bytes: 0,
            close_sent: false,
        };
        s.decode_available_frames();
        s
    }

    fn decode_available_frames(&mut self) -> bool {
        let mut queued_pong = false;
        loop {
            match try_decode_ws_server_frame(&self.read_raw) {
                DecodeFrameResult::NeedMore => break,
                DecodeFrameResult::Eof => {
                    self.read_raw.clear();
                    self.read_eof = true;
                    break;
                }
                DecodeFrameResult::ProtocolError => {
                    self.read_raw.clear();
                    self.read_err = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid WebSocket frame from relay",
                    ));
                    self.read_eof = true;
                    break;
                }
                DecodeFrameResult::Payload {
                    opcode,
                    data,
                    consumed,
                } => {
                    self.read_raw.drain(..consumed);
                    match opcode {
                        0x0..=0x2 => {
                            self.read_decoded.extend(data);
                        }
                        0x9 => {
                            // Queue Pong (0xA) onto write_buf bounded to 256 KiB.
                            let pong = encode_ws_client_frame(0xA, &data);
                            if self.write_pos >= self.write_buf.len() {
                                self.write_buf.clear();
                                self.write_pos = 0;
                            }
                            if self.write_buf.len().saturating_add(pong.len()) <= 256 * 1024 {
                                self.write_buf.extend_from_slice(&pong);
                                queued_pong = true;
                                if let Some(w) = self.write_waker.take() {
                                    w.wake();
                                }
                            }
                        }
                        0xA => {}
                        _ => {}
                    }
                }
            }
        }
        queued_pong
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WSS relay inner stream wrote 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WssTcpTunnelStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_decoded.is_empty() {
            let max_take = buf.remaining().min(self.read_decoded.len());
            for _ in 0..max_take {
                if let Some(byte) = self.read_decoded.pop_front() {
                    buf.put_slice(&[byte]);
                }
            }
            return Poll::Ready(Ok(()));
        }

        if self.write_pos < self.write_buf.len() && self.write_waker.is_none() {
            let _ = self.flush_write_buf(cx);
        }

        if let Some(err) = self.read_err.take() {
            return Poll::Ready(Err(err));
        }

        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        let mut tmp = [0u8; 8192];
        loop {
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => {
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        self.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                    let queued_pong = self.decode_available_frames();
                    if queued_pong && self.write_waker.is_none() {
                        let _ = self.flush_write_buf(cx);
                    }
                    if let Some(err) = self.read_err.take() {
                        return Poll::Ready(Err(err));
                    }
                    if !self.read_decoded.is_empty() {
                        let max_take = buf.remaining().min(self.read_decoded.len());
                        for _ in 0..max_take {
                            if let Some(byte) = self.read_decoded.pop_front() {
                                buf.put_slice(&[byte]);
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if self.read_eof {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WssTcpTunnelStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_buf.len() {
            match self.flush_write_buf(cx) {
                Poll::Pending => {
                    self.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    self.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    self.write_waker = None;
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WS_FRAME_CHUNK);
        let frame = encode_ws_client_frame(0x2, &buf[..take]);
        self.write_buf = frame;
        self.write_pos = 0;
        self.pending_app_bytes = take;
        match self.flush_write_buf(cx) {
            Poll::Pending => {
                // Report bytes accepted into frame buffer; do not leave a stale waker since we return Ready.
                self.write_waker = None;
                self.pending_app_bytes = 0;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Ok(())) => {
                self.write_waker = None;
                self.pending_app_bytes = 0;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => {
                self.write_waker = None;
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_write_buf(cx) {
            Poll::Pending => {
                self.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                self.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                self.write_waker = None;
            }
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => {
                self.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            other => {
                self.write_waker = None;
                other
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent {
            self.close_sent = true;
            let close_frame = encode_ws_client_frame(0x8, &[]);
            if self.write_pos >= self.write_buf.len() {
                self.write_buf.clear();
                self.write_pos = 0;
            }
            self.write_buf.extend_from_slice(&close_frame);
        }
        match self.flush_write_buf(cx) {
            Poll::Pending => {
                self.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                self.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                self.write_waker = None;
            }
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => {
                self.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            other => {
                self.write_waker = None;
                other
            }
        }
    }
}

pub type BoxedAsyncStream = Box<dyn AsyncIoStream>;

pub trait AsyncIoStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncIoStream for T {}

async fn perform_ws_tunnel_handshake<S>(
    mut stream: S,
    host_header: &str,
    request_path: &str,
    auth_token: Option<&str>,
    timeout: Duration,
) -> Result<WssTcpTunnelStream<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let expected_accept = crate::telegram_ws::compute_ws_accept_key(&ws_key);

    let auth_hdr = match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "WSS relay auth token contains control characters".to_string(),
                ));
            }
            format!("Authorization: Bearer {t}\r\n")
        }
        None => String::new(),
    };

    let req = format!(
        "GET {request_path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n{auth_hdr}\r\n"
    );

    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("WSS relay upgrade write timed out".to_string()))??;

    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= 16_384 {
            return Err(TransportError::Protocol(
                "WSS relay HTTP upgrade header exceeded 16 KiB".to_string(),
            ));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "WSS relay upgrade response timed out".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut buf))
            .await
            .map_err(|_| {
                TransportError::Timeout("WSS relay upgrade read timed out".to_string())
            })??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "WSS relay closed during upgrade".to_string(),
            ));
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 401 || status == 403 {
        return Err(TransportError::Auth(format!(
            "WSS relay rejected credentials (HTTP {status})"
        )));
    }
    if status != 101 {
        return Err(TransportError::Protocol(format!(
            "WSS relay unexpected HTTP status {status}"
        )));
    }
    if !crate::telegram_ws::verify_ws_upgrade_headers(&head, &expected_accept) {
        return Err(TransportError::Protocol(
            "WSS relay 101 missing valid Upgrade/Connection/Sec-WebSocket-Accept headers"
                .to_string(),
        ));
    }

    let leftover = raw[hdr_end + 4..].to_vec();
    Ok(WssTcpTunnelStream::new(stream, leftover))
}

pub async fn resolve_public_host_protected(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<SocketAddr>, TransportError> {
    resolve_relay_addrs(host, port, allow_ipv6, timeout, protector).await
}

pub(crate) async fn resolve_relay_addrs(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<SocketAddr>, TransportError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !allow_test_loopback(ip) {
            return Err(TransportError::InvalidConfig(format!(
                "refusing private/LAN relay IP {ip}"
            )));
        }
        if !allow_ipv6 && ip.is_ipv6() {
            return Err(TransportError::InvalidConfig(format!(
                "IPv6 disabled for relay IP {ip}"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut out = Vec::with_capacity(4);
    let tls = TlsClientProfile::default();
    const CLEAN_DOH: [([u8; 4], &str); 2] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
    ];
    let qtypes: &[u16] = if allow_ipv6 { &[1, 28] } else { &[1] };
    for (octets, doh_host) in CLEAN_DOH {
        let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
        for &qtype in qtypes {
            if let Ok(q) = build_dns_query(0x4b11, host, qtype) {
                if let Ok(resp) = resolve_dns_doh(
                    sa,
                    doh_host,
                    "/dns-query",
                    &q,
                    &tls,
                    timeout.min(Duration::from_millis(1300)),
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && (allow_ipv6 || ip.is_ipv4()) {
                                let cand = SocketAddr::new(ip, port);
                                if !out.contains(&cand) {
                                    out.push(cand);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }

    if out.is_empty() {
        let sys = tokio::time::timeout(
            timeout.min(Duration::from_millis(2000)),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| TransportError::Timeout(format!("DNS lookup timed out for {host}")))??;
        for sa in sys {
            if !is_private_or_lan_ip(sa.ip()) && (allow_ipv6 || sa.is_ipv4()) && !out.contains(&sa)
            {
                out.push(sa);
            }
        }
    }

    if out.is_empty() {
        return Err(TransportError::InvalidConfig(format!(
            "No reachable IP resolved for WSS relay {host}"
        )));
    }
    Ok(out)
}

/// Metadata describing which Layer 1 (clean-edge) and Layer 2 (outer DPI desync) steps
/// unlocked the WSS relay tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConnectMeta {
    pub connected_addr: SocketAddr,
    pub used_edge_override: bool,
    pub used_cf_clean_edge: bool,
    pub used_outer_desync: Option<DesyncStrategy>,
}

pub(crate) const OUTER_RELAY_DESYNC_CASCADE: [DesyncStrategy; 6] = [
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::EarlyName,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
];

/// Resolves candidate socket addresses for an external relay, applying a validated non-private
/// `edge_override` first and tracking whether the origin sits on Cloudflare AS13335.
pub(crate) async fn resolve_relay_candidates(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    edge_override: Option<SocketAddr>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(Vec<(SocketAddr, bool, bool)>, bool, Option<IpAddr>), TransportError> {
    let mut addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(6);
    if let Some(ov) = edge_override {
        if !is_private_or_lan_ip(ov.ip()) && (allow_ipv6 || ov.ip().is_ipv4()) {
            addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
        }
    }
    let resolved_res = resolve_relay_addrs(host, port, allow_ipv6, timeout, protector).await;
    let mut saw_cf_origin = addrs.iter().any(|(_, _, is_cf)| *is_cf);
    let mut blocked_cf_ip: Option<IpAddr> = None;
    match resolved_res {
        Ok(resolved) => {
            for sa in resolved {
                if is_cloudflare_ip(sa.ip()) {
                    saw_cf_origin = true;
                    blocked_cf_ip.get_or_insert(sa.ip());
                }
                if addrs.iter().all(|(existing, _, _)| *existing != sa) {
                    addrs.push((sa, false, false));
                }
            }
        }
        Err(e) if addrs.is_empty() => return Err(e),
        Err(_) => {}
    }
    Ok((addrs, saw_cf_origin, blocked_cf_ip))
}

/// Dials a relay TCP or TLS stream with optional Layer 2 outer DPI desync override or cascade.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_relay_stream(
    addr: SocketAddr,
    use_tls: bool,
    sni: &str,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    desync_mode: TcpDesyncMode,
    outer_desync_override: Option<DesyncStrategy>,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(BoxedAsyncStream, Option<DesyncStrategy>), TransportError> {
    if !use_tls {
        let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
        return Ok((Box::new(tcp), None));
    }

    let explicit_strat = outer_desync_override.or_else(|| {
        (desync_mode != TcpDesyncMode::Auto).then(|| resolve_strategy(desync_mode, None))
    });
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    match explicit_strat {
        Some(strat) => {
            let desync = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
            let tls = connect_tls_stream(desync, sni, tls_profile, timeout).await?;
            Ok((Box::new(tls), Some(strat)))
        }
        None => match connect_tls_stream(tcp, sni, tls_profile, timeout).await {
            Ok(tls) => Ok((Box::new(tls), None)),
            Err(e @ TransportError::TlsCert(_)) => Err(e),
            Err(first_err) => {
                let mut last_err = first_err;
                let cascade: &[DesyncStrategy] = if allow_outer_desync_cascade {
                    &OUTER_RELAY_DESYNC_CASCADE
                } else {
                    &OUTER_RELAY_DESYNC_CASCADE[..1]
                };
                for &strat in cascade {
                    let Ok(tcp2) = connect_tcp_protected(addr, timeout, protector, true).await
                    else {
                        break;
                    };
                    let desync = DesyncFirstWriteStream::with_strategy(tcp2, compat.clone(), strat);
                    match connect_tls_stream(desync, sni, tls_profile, timeout).await {
                        Ok(tls) => return Ok((Box::new(tls), Some(strat))),
                        Err(e @ TransportError::TlsCert(_)) => return Err(e),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        },
    }
}

/// Connects to a serverless WSS-to-TCP relay with optional Layer 1 clean-edge IP/port override,
/// Layer 2 outer DPI desync override or bounded fallback cascade, and backup URL failover.
#[allow(clippy::too_many_arguments)]
pub async fn connect_wss_tcp_relay_with_options(
    cfg: &WssRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    if cfg.backup_urls.is_empty() {
        return connect_wss_tcp_relay_single(
            cfg,
            target_host,
            target_port,
            auth_token,
            tls_profile,
            compat,
            edge_override,
            outer_desync_override,
            allow_cf_edge_discovery,
            allow_outer_desync_cascade,
            timeout,
            protector,
        )
        .await;
    }
    let rotator = crate::xhttp::RelayUrlRotator::new(&cfg.url, &cfg.backup_urls);
    let total = 1 + cfg.backup_urls.len().min(7);
    let mut last_err = TransportError::Protocol("WSS relay unavailable".to_string());
    let mut seen = Vec::with_capacity(total);
    for idx in 0..total {
        let Some(url) = (if idx == 0 {
            rotator.current()
        } else {
            rotator.advance()
        }) else {
            break;
        };
        if seen.contains(&url) {
            break;
        }
        seen.push(url.clone());
        let mut attempt_cfg = cfg.clone();
        attempt_cfg.url = url;
        match connect_wss_tcp_relay_single(
            &attempt_cfg,
            target_host,
            target_port,
            auth_token,
            tls_profile,
            compat,
            if idx == 0 { edge_override } else { None },
            outer_desync_override,
            allow_cf_edge_discovery,
            allow_outer_desync_cascade,
            timeout,
            protector,
        )
        .await
        {
            Ok(ok) => return Ok(ok),
            Err(e @ (TransportError::Auth(_) | TransportError::TlsCert(_))) => return Err(e),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn connect_wss_tcp_relay_single(
    cfg: &WssRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(WssTcpTunnelStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let parsed = parse_wss_relay_url(&cfg.url)?;
    let mut addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(6);
    if let Some(ov) = edge_override {
        if !is_private_or_lan_ip(ov.ip()) && (cfg.allow_ipv6 || ov.ip().is_ipv4()) {
            addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
        }
    }
    let resolved_res = resolve_relay_addrs(
        &parsed.host,
        parsed.port,
        cfg.allow_ipv6,
        timeout,
        protector,
    )
    .await;
    let mut saw_cf_origin = addrs.iter().any(|(_, _, is_cf)| *is_cf);
    let mut blocked_cf_ip: Option<IpAddr> = None;
    match resolved_res {
        Ok(resolved) => {
            for sa in resolved {
                if is_cloudflare_ip(sa.ip()) {
                    saw_cf_origin = true;
                    blocked_cf_ip.get_or_insert(sa.ip());
                }
                if addrs.iter().all(|(existing, _, _)| *existing != sa) {
                    addrs.push((sa, false, false));
                }
            }
        }
        Err(e) if addrs.is_empty() => return Err(e),
        Err(_) => {}
    }

    let sni = cfg
        .sni_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&parsed.host);
    let host_header =
        if (parsed.use_tls && parsed.port == 443) || (!parsed.use_tls && parsed.port == 80) {
            parsed.host.clone()
        } else {
            format!("{}:{}", parsed.host, parsed.port)
        };
    let req_path = build_wss_tunnel_request_path_with_query(
        &parsed.base_path,
        parsed.base_query.as_deref(),
        target_host,
        target_port,
    );

    let mut ws_tls_profile = tls_profile.clone();
    ws_tls_profile.alpn_http11 = true;

    let mut last_err = TransportError::Protocol("WSS relay unreachable".to_string());
    let mut tcp_succeeded_once = false;
    let mut idx = 0usize;
    let mut cf_discovery_done = false;
    while idx < addrs.len() && idx < 6 {
        let (addr, is_edge_override, is_cf_discovered) = addrs[idx];
        idx += 1;

        if !parsed.use_tls {
            match connect_tcp_protected(addr, timeout, protector, true).await {
                Ok(tcp) => {
                    tcp_succeeded_once = true;
                    let boxed: BoxedAsyncStream = Box::new(tcp);
                    match perform_ws_tunnel_handshake(
                        boxed,
                        &host_header,
                        &req_path,
                        auth_token,
                        timeout,
                    )
                    .await
                    {
                        Ok(ws) => {
                            return Ok((
                                ws,
                                RelayConnectMeta {
                                    connected_addr: addr,
                                    used_edge_override: is_edge_override || is_cf_discovered,
                                    used_cf_clean_edge: is_cf_discovered,
                                    used_outer_desync: None,
                                },
                            ));
                        }
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                }
                Err(e) => {
                    last_err = e;
                    continue;
                }
            }
        }

        let explicit_strat = outer_desync_override.or_else(|| {
            (cfg.desync_mode != TcpDesyncMode::Auto)
                .then(|| resolve_strategy(cfg.desync_mode, None))
        });

        let tcp: TcpStream = match connect_tcp_protected(addr, timeout, protector, true).await {
            Ok(s) => {
                tcp_succeeded_once = true;
                s
            }
            Err(e) => {
                last_err = e;
                // Trigger Layer 1 Cloudflare clean-edge + alt port discovery if all resolved IPs fail TCP.
                if idx == addrs.len()
                    && !tcp_succeeded_once
                    && allow_cf_edge_discovery
                    && saw_cf_origin
                    && !cf_discovery_done
                {
                    cf_discovery_done = true;
                    let discovered = discover_reachable_cloudflare_edge_with_ref(
                        blocked_cf_ip,
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        timeout.min(Duration::from_millis(1200)),
                        protector,
                    )
                    .await;
                    for edge in discovered.into_iter().take(3) {
                        if addrs.iter().all(|(existing, _, _)| *existing != edge) {
                            addrs.push((edge, true, true));
                        }
                    }
                }
                continue;
            }
        };

        let mut used_desync: Option<DesyncStrategy> = None;
        let first_stream: BoxedAsyncStream = match explicit_strat {
            Some(strat) => {
                let desync = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
                match connect_tls_stream(desync, sni, &ws_tls_profile, timeout).await {
                    Ok(tls) => {
                        used_desync = Some(strat);
                        Box::new(tls)
                    }
                    Err(e @ TransportError::TlsCert(_)) => return Err(e),
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                }
            }
            None => match connect_tls_stream(tcp, sni, &ws_tls_profile, timeout).await {
                Ok(tls) => Box::new(tls),
                Err(e @ TransportError::TlsCert(_)) => return Err(e),
                Err(first_err) => {
                    last_err = first_err;
                    let cascade: &[DesyncStrategy] = if allow_outer_desync_cascade {
                        &OUTER_RELAY_DESYNC_CASCADE
                    } else {
                        &OUTER_RELAY_DESYNC_CASCADE[..1]
                    };
                    let mut unlocked_tls: Option<BoxedAsyncStream> = None;
                    for &strat in cascade {
                        let Ok(tcp2) = connect_tcp_protected(addr, timeout, protector, true).await
                        else {
                            break;
                        };
                        let desync =
                            DesyncFirstWriteStream::with_strategy(tcp2, compat.clone(), strat);
                        match connect_tls_stream(desync, sni, &ws_tls_profile, timeout).await {
                            Ok(tls) => {
                                used_desync = Some(strat);
                                unlocked_tls = Some(Box::new(tls));
                                break;
                            }
                            Err(e @ TransportError::TlsCert(_)) => return Err(e),
                            Err(e) => last_err = e,
                        }
                    }
                    match unlocked_tls {
                        Some(s) => s,
                        None => continue,
                    }
                }
            },
        };

        match perform_ws_tunnel_handshake(
            first_stream,
            &host_header,
            &req_path,
            auth_token,
            timeout,
        )
        .await
        {
            Ok(ws) => {
                return Ok((
                    ws,
                    RelayConnectMeta {
                        connected_addr: addr,
                        used_edge_override: is_edge_override || is_cf_discovered,
                        used_cf_clean_edge: is_cf_discovered,
                        used_outer_desync: used_desync,
                    },
                ));
            }
            Err(e @ TransportError::Auth(_)) => return Err(e),
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

/// Connects to a serverless WSS-to-TCP relay (Google Cloud Run / Cloudflare Worker),
/// automatically trying DPI desync if the relay domain's TLS handshake is interfered with.
#[allow(clippy::too_many_arguments)]
pub async fn connect_wss_tcp_relay(
    cfg: &WssRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<WssTcpTunnelStream<BoxedAsyncStream>, TransportError> {
    connect_wss_tcp_relay_with_options(
        cfg,
        target_host,
        target_port,
        auth_token,
        tls_profile,
        compat,
        None,
        None,
        true,
        false,
        timeout,
        protector,
    )
    .await
    .map(|(ws, _)| ws)
}

/// Probes a `WssRelayConfig` by opening a tunnel to `example.com:443` and verifying TLS inside.
pub async fn probe_wss_relay(
    cfg: &WssRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let stream = connect_wss_tcp_relay(
        cfg,
        "example.com",
        443,
        auth_token,
        tls_profile,
        &LocalCompatProfile::default(),
        timeout,
        protector,
    )
    .await?;
    let mut inner_tls_profile = tls_profile.clone();
    inner_tls_profile.alpn_http11 = true;
    let _inner_tls = connect_tls_stream(stream, "example.com", &inner_tls_profile, timeout).await?;
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::net::TcpListener;

    #[test]
    fn parse_wss_relay_url_supports_wss_https_and_paths() {
        let p1 = parse_wss_relay_url("wss://my-relay.a.run.app").ok();
        assert_eq!(
            p1,
            Some(ParsedWssRelayUrl {
                host: "my-relay.a.run.app".to_string(),
                port: 443,
                base_path: "/tunnel".to_string(),
                base_query: None,
                use_tls: true,
            })
        );
        let p2 = parse_wss_relay_url("https://relay.example.com:8443/ws").ok();
        assert_eq!(
            p2,
            Some(ParsedWssRelayUrl {
                host: "relay.example.com".to_string(),
                port: 8443,
                base_path: "/ws".to_string(),
                base_query: None,
                use_tls: true,
            })
        );
        let p3 = parse_wss_relay_url("wss://edge.example.com/?proxyip=198.51.100.7:443").ok();
        assert_eq!(
            p3,
            Some(ParsedWssRelayUrl {
                host: "edge.example.com".to_string(),
                port: 443,
                base_path: "/tunnel".to_string(),
                base_query: Some("proxyip=198.51.100.7:443".to_string()),
                use_tls: true,
            })
        );
        assert_eq!(
            build_wss_tunnel_request_path_with_query(
                "/tunnel",
                Some("proxyip=198.51.100.7:443"),
                "example.com",
                443,
            ),
            "/tunnel?proxyip=198.51.100.7:443&dst=example.com&port=443"
        );
        assert!(parse_wss_relay_url("ftp://bad").is_err());
    }

    #[tokio::test]
    async fn ws_tunnel_stream_masks_client_frames_enforces_auth_and_echoes_binary(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if idx == 0 {
                    // First connection: wrong/missing token -> 401
                    assert!(!req.contains("Bearer secret-123"));
                    let _ = sock
                        .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    continue;
                }
                assert!(req.contains("GET /tunnel?dst=api.openai.com&port=443 HTTP/1.1"));
                assert!(req.contains("Authorization: Bearer secret-123"));
                let ws_key = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim())
                    })
                    .unwrap_or("");
                let accept = crate::telegram_ws::compute_ws_accept_key(ws_key);
                let ok_resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                let _ = sock.write_all(ok_resp.as_bytes()).await;

                // Read masked client binary frame and verify mask bit is set.
                let mut frame = vec![0u8; 256];
                let fn_len = sock.read(&mut frame).await.unwrap_or(0);
                assert!(fn_len >= 6);
                assert_eq!(frame[0], 0x82); // FIN + Binary
                assert_ne!(frame[1] & 0x80, 0); // MASK=1 required by RFC 6455
                let plen = (frame[1] & 0x7f) as usize;
                let mask = &frame[2..6];
                let mut payload = frame[6..6 + plen].to_vec();
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                assert_eq!(payload, b"hello-relay");

                // Send Ping then unmasked Binary reply.
                let _ = sock.write_all(&[0x89, 0x02, b'p', b'1']).await;
                let mut reply = vec![0x82, payload.len() as u8];
                reply.extend_from_slice(&payload);
                let _ = sock.write_all(&reply).await;
            }
        });

        let cfg = WssRelayConfig {
            url: format!("ws://127.0.0.1:{port}/tunnel"),
            backup_urls: Vec::new(),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
        };
        let protector = NoopProtector;

        let err = connect_wss_tcp_relay(
            &cfg,
            "api.openai.com",
            443,
            None,
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            &protector,
        )
        .await;
        assert!(matches!(err, Err(TransportError::Auth(_))));

        let mut ws = connect_wss_tcp_relay(
            &cfg,
            "api.openai.com",
            443,
            Some("secret-123"),
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            &protector,
        )
        .await?;

        ws.write_all(b"hello-relay").await?;
        ws.flush().await?;
        let mut echoed = [0u8; 32];
        let n = ws.read(&mut echoed).await?;
        assert_eq!(&echoed[..n], b"hello-relay");

        let _ = server.await;
        Ok(())
    }

    #[tokio::test]
    async fn ws_tunnel_rejects_101_without_valid_sec_websocket_accept(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: FORGED_INVALID_ACCEPT\r\n\r\n",
                    )
                    .await;
            }
        });
        let cfg = WssRelayConfig {
            url: format!("ws://127.0.0.1:{port}/tunnel"),
            backup_urls: Vec::new(),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
        };
        let err = connect_wss_tcp_relay(
            &cfg,
            "api.openai.com",
            443,
            None,
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            &NoopProtector,
        )
        .await;
        assert!(matches!(err, Err(TransportError::Protocol(_))));
        let _ = server.await;
        Ok(())
    }

    #[tokio::test]
    async fn resolve_relay_addrs_rejects_private_ip_from_system_dns() {
        let res = resolve_relay_addrs(
            "localhost",
            443,
            true,
            Duration::from_secs(1),
            &NoopProtector,
        )
        .await;
        assert!(matches!(res, Err(TransportError::InvalidConfig(_))));
    }

    #[test]
    fn iter3_parse_wss_relay_url_preserves_query_without_slash() {
        let Ok(parsed) = parse_wss_relay_url("wss://relay.example.com?token=1") else {
            panic!("expected valid wss URL with query and no slash");
        };
        assert_eq!(parsed.host, "relay.example.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.base_path, "/tunnel");
        assert_eq!(parsed.base_query.as_deref(), Some("token=1"));
        let path = build_wss_tunnel_request_path_with_query(
            &parsed.base_path,
            parsed.base_query.as_deref(),
            "example.org",
            443,
        );
        assert!(path.starts_with("/tunnel?token=1&"));
    }
}
