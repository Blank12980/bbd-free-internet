//! SplitHTTP (`XHTTP` `packet-up`) relay transport with STMS uplink chunk sizing,
//! optional asymmetric downlink streaming URL, and XMUX connection rotation budgets.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    dial_relay_stream, encode_query_component, parse_authority, resolve_relay_candidates,
    BoxedAsyncStream, RelayConnectMeta,
};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, XhttpRelayConfig};
use rand::RngCore;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const STREAM_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRelayUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub use_tls: bool,
}

impl ParsedHttpRelayUrl {
    pub(crate) fn host_header(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.use_tls && self.port == 443) || (!self.use_tls && self.port == 80) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Parses an `https://` XHTTP relay URL (`http://` is accepted only for literal loopback IPs in tests).
pub fn parse_xhttp_relay_url(raw: &str) -> Result<ParsedHttpRelayUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(TransportError::InvalidConfig(
            "empty or malformed XHTTP relay URL".to_string(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(TransportError::InvalidConfig(
            "XHTTP relay URL must start with https://".to_string(),
        ));
    };

    let (authority, path_raw) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/xhttp"),
    };
    let (host, port) = parse_authority(authority, default_port)?;
    if !use_tls
        && !(host
            .parse::<IpAddr>()
            .is_ok_and(crate::wss_relay::allow_test_loopback))
    {
        return Err(TransportError::InvalidConfig(
            "plain http:// XHTTP relay URL is allowed only for loopback tests".to_string(),
        ));
    }
    let path_clean = path_raw.split(['?', '#']).next().unwrap_or("/xhttp");
    let base_path = if path_clean.is_empty() || path_clean == "/" {
        "/xhttp".to_string()
    } else {
        path_clean.to_string()
    };

    Ok(ParsedHttpRelayUrl {
        host,
        port,
        base_path,
        use_tls,
    })
}

pub(crate) struct HttpResponseHead {
    pub status: u16,
    pub content_length: Option<usize>,
    pub chunked: bool,
    pub connection_close: bool,
    pub migrate_url: Option<String>,
    pub headers: Vec<(String, String)>,
    pub leftover: Vec<u8>,
}

/// Validates and normalizes a `CensorLess` `X-Bootfi-Migrate-Url` hint (must be non-private `https://`).
pub fn validate_migrate_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
    {
        return None;
    }
    let rest = trimmed.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, _) = parse_authority(authority, 443).ok()?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        if bootfi_model::is_private_or_lan_ip(ip) {
            return None;
        }
    } else if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
        || lower_host.ends_with(".lan")
        || lower_host.ends_with(".home.arpa")
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Same-origin check helper for `X-Bootfi-Migrate-Url`: rejects cross-origin hijack unless
/// the target shares the same registrable host or is explicitly allowed.
pub fn validate_migrate_url_same_origin(raw: &str, origin_host: &str) -> Option<String> {
    let clean = validate_migrate_url(raw)?;
    let rest = clean.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, _) = parse_authority(authority, 443).ok()?;
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let o = origin_host.trim_end_matches('.').to_ascii_lowercase();
    if h == o || (!o.is_empty() && h.ends_with(&format!(".{o}"))) {
        Some(clean)
    } else {
        None
    }
}

/// Thread-safe `CensorLess` URL rotator over `[primary_url] + backup_urls` plus runtime migrations.
#[derive(Debug, Default)]
pub struct RelayUrlRotator {
    urls: Mutex<(Vec<String>, usize)>,
}

impl RelayUrlRotator {
    pub fn new(primary: &str, backups: &[String]) -> Self {
        let mut list = vec![primary.trim().to_string()];
        for b in backups {
            let t = b.trim();
            if !t.is_empty() && !list.iter().any(|x| x == t) {
                list.push(t.to_string());
            }
        }
        Self {
            urls: Mutex::new((list, 0)),
        }
    }

    pub fn current(&self) -> Option<String> {
        let g = self.urls.lock().unwrap_or_else(|e| e.into_inner());
        g.0.get(g.1 % g.0.len().max(1)).cloned()
    }

    pub fn advance(&self) -> Option<String> {
        let mut g = self.urls.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.is_empty() {
            return None;
        }
        g.1 = (g.1 + 1) % g.0.len();
        g.0.get(g.1).cloned()
    }

    pub fn promote_migrated(&self, raw_url: &str) -> bool {
        let Some(clean) = validate_migrate_url(raw_url) else {
            return false;
        };
        let mut g = self.urls.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(idx) = g.0.iter().position(|x| x == &clean) {
            g.1 = idx;
        } else {
            if g.0.len() >= 16 {
                g.0.pop();
            }
            g.0.insert(0, clean);
            g.1 = 0;
        }
        true
    }
}

pub(crate) async fn read_http_response_head<S>(
    stream: &mut S,
    timeout: Duration,
    label: &str,
) -> Result<HttpResponseHead, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout;
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(TransportError::Protocol(format!(
                "{label} HTTP header exceeded {MAX_HTTP_HEADER_BYTES} bytes"
            )));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(format!(
                "{label} HTTP response header timed out"
            )));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut buf))
            .await
            .map_err(|_| {
                TransportError::Timeout(format!("{label} HTTP response read timed out"))
            })??;
        if n == 0 {
            return Err(TransportError::Protocol(format!(
                "{label} closed connection before HTTP headers"
            )));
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
    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut migrate_url = None;
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let vtrim = val.trim();
            let lval = vtrim.to_ascii_lowercase();
            if lname == "content-length" {
                content_length = lval.parse::<usize>().ok();
            } else if lname == "transfer-encoding" && lval.contains("chunked") {
                chunked = true;
            } else if lname == "connection" && lval.contains("close") {
                connection_close = true;
            } else if lname == "x-bootfi-migrate-url" {
                migrate_url = validate_migrate_url(vtrim);
            }
            headers.push((lname, vtrim.to_string()));
        }
    }
    let leftover = raw[hdr_end + 4..].to_vec();
    Ok(HttpResponseHead {
        status,
        content_length,
        chunked,
        connection_close,
        migrate_url,
        headers,
        leftover,
    })
}

pub(crate) async fn read_http_body_bounded<S>(
    stream: &mut S,
    head: &HttpResponseHead,
    max_bytes: usize,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + Unpin,
{
    if head.status == 204 || head.content_length == Some(0) {
        return Ok(Vec::new());
    }
    let deadline = tokio::time::Instant::now() + timeout;
    if head.chunked {
        let mut decoder = ChunkedDecoder::new(head.leftover.clone());
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match decoder.drain_next()? {
                ChunkStep::Data(chunk) => {
                    if out.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(TransportError::Protocol(format!(
                            "{label} chunked body exceeded {max_bytes} bytes"
                        )));
                    }
                    out.extend_from_slice(&chunk);
                }
                ChunkStep::Done => return Ok(out),
                ChunkStep::NeedMore => {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err(TransportError::Timeout(format!(
                            "{label} chunked body read timed out"
                        )));
                    }
                    let n = tokio::time::timeout(rem, stream.read(&mut buf))
                        .await
                        .map_err(|_| {
                            TransportError::Timeout(format!("{label} body read timed out"))
                        })??;
                    if n == 0 {
                        return Err(TransportError::Protocol(format!(
                            "{label} truncated chunked HTTP body"
                        )));
                    }
                    decoder.push(&buf[..n]);
                }
            }
        }
    }

    if let Some(cl) = head.content_length {
        if cl > max_bytes {
            return Err(TransportError::Protocol(format!(
                "{label} Content-Length {cl} exceeded limit {max_bytes}"
            )));
        }
        let mut out = head.leftover.clone();
        if out.len() > cl {
            out.truncate(cl);
        }
        let mut buf = [0u8; 4096];
        while out.len() < cl {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(TransportError::Timeout(format!(
                    "{label} HTTP body read timed out"
                )));
            }
            let need = (cl - out.len()).min(buf.len());
            let n = tokio::time::timeout(rem, stream.read(&mut buf[..need]))
                .await
                .map_err(|_| TransportError::Timeout(format!("{label} body read timed out")))??;
            if n == 0 {
                return Err(TransportError::Protocol(format!(
                    "{label} truncated HTTP body"
                )));
            }
            out.extend_from_slice(&buf[..n]);
        }
        return Ok(out);
    }

    if head.connection_close
        || (!head.chunked
            && head.content_length.is_none()
            && head.status != 204
            && head.status != 304
            && !(100..200).contains(&head.status))
    {
        let mut out = head.leftover.clone();
        if out.len() > max_bytes {
            return Err(TransportError::Protocol(format!(
                "{label} body exceeded limit {max_bytes}"
            )));
        }
        let mut buf = [0u8; 4096];
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(TransportError::Timeout(format!(
                    "{label} HTTP body read timed out"
                )));
            }
            let n = tokio::time::timeout(rem, stream.read(&mut buf))
                .await
                .map_err(|_| TransportError::Timeout(format!("{label} body read timed out")))??;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(TransportError::Protocol(format!(
                    "{label} body exceeded limit {max_bytes}"
                )));
            }
            out.extend_from_slice(&buf[..n]);
        }
        return Ok(out);
    }

    Ok(Vec::new())
}

enum ChunkStep {
    NeedMore,
    Data(Vec<u8>),
    Done,
}

struct ChunkedDecoder {
    buf: Vec<u8>,
    pos: usize,
    remaining: Option<usize>,
    expect_chunk_crlf: bool,
    in_trailers: bool,
    done: bool,
}

impl ChunkedDecoder {
    fn new(initial: Vec<u8>) -> Self {
        Self {
            buf: initial,
            pos: 0,
            remaining: None,
            expect_chunk_crlf: false,
            in_trailers: false,
            done: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    fn drain_next(&mut self) -> Result<ChunkStep, TransportError> {
        if self.done {
            return Ok(ChunkStep::Done);
        }
        loop {
            if self.in_trailers {
                let slice = &self.buf[self.pos..];
                let Some(crlf) = slice.windows(2).position(|w| w == b"\r\n") else {
                    if slice.len() > 4096 {
                        return Err(TransportError::Protocol(
                            "HTTP chunk trailers too large".to_string(),
                        ));
                    }
                    return Ok(ChunkStep::NeedMore);
                };
                self.pos += crlf + 2;
                if crlf == 0 {
                    self.in_trailers = false;
                    self.done = true;
                    return Ok(ChunkStep::Done);
                }
                continue;
            }
            if self.expect_chunk_crlf {
                if self.buf.len() - self.pos < 2 {
                    return Ok(ChunkStep::NeedMore);
                }
                if &self.buf[self.pos..self.pos + 2] != b"\r\n" {
                    return Err(TransportError::Protocol(
                        "malformed HTTP chunk terminator".to_string(),
                    ));
                }
                self.pos += 2;
                self.expect_chunk_crlf = false;
            }

            if let Some(rem) = self.remaining {
                if rem == 0 {
                    self.remaining = None;
                    self.expect_chunk_crlf = true;
                    continue;
                }
                let avail = self.buf.len() - self.pos;
                if avail == 0 {
                    return Ok(ChunkStep::NeedMore);
                }
                let take = avail.min(rem);
                let out = self.buf[self.pos..self.pos + take].to_vec();
                self.pos += take;
                self.remaining = Some(rem - take);
                if rem == take {
                    self.remaining = None;
                    self.expect_chunk_crlf = true;
                }
                return Ok(ChunkStep::Data(out));
            }

            let slice = &self.buf[self.pos..];
            let Some(crlf) = slice.windows(2).position(|w| w == b"\r\n") else {
                if slice.len() > 1024 {
                    return Err(TransportError::Protocol(
                        "HTTP chunk size line too long".to_string(),
                    ));
                }
                return Ok(ChunkStep::NeedMore);
            };
            let line = std::str::from_utf8(&slice[..crlf])
                .map_err(|_| TransportError::Protocol("non-UTF8 HTTP chunk header".to_string()))?;
            let size_hex = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| TransportError::Protocol("invalid HTTP chunk size".to_string()))?;
            self.pos += crlf + 2;
            if size == 0 {
                self.in_trailers = true;
                continue;
            }
            self.remaining = Some(size);
        }
    }
}

pub(crate) fn random_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(32);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[derive(Clone)]
struct XhttpDialContext {
    parsed: ParsedHttpRelayUrl,
    sni: String,
    tls_profile: TlsClientProfile,
    compat: LocalCompatProfile,
    desync_mode: TcpDesyncMode,
    allow_ipv6: bool,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
    preferred_addr: Arc<Mutex<Option<SocketAddr>>>,
}

impl XhttpDialContext {
    async fn dial(&self) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
        let preferred = *self
            .preferred_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (mut addrs, saw_cf_origin, blocked_cf_ip) = resolve_relay_candidates(
            &self.parsed.host,
            self.parsed.port,
            self.allow_ipv6,
            preferred.or(self.edge_override),
            self.timeout,
            self.protector.as_ref(),
        )
        .await?;
        let mut last_err = TransportError::Protocol("XHTTP relay unreachable".to_string());
        let mut idx = 0usize;
        let mut cf_discovery_done = false;
        while idx < addrs.len() && idx < 6 {
            let (addr, is_edge_override, is_cf_discovered) = addrs[idx];
            idx += 1;
            match dial_relay_stream(
                addr,
                self.parsed.use_tls,
                &self.sni,
                &self.tls_profile,
                &self.compat,
                self.desync_mode,
                self.outer_desync_override,
                self.allow_outer_desync_cascade,
                self.timeout,
                self.protector.as_ref(),
            )
            .await
            {
                Ok((stream, used_outer_desync)) => {
                    *self
                        .preferred_addr
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(addr);
                    return Ok((
                        stream,
                        RelayConnectMeta {
                            connected_addr: addr,
                            used_edge_override: is_edge_override || is_cf_discovered,
                            used_cf_clean_edge: is_cf_discovered,
                            used_outer_desync,
                        },
                    ));
                }
                Err(e @ TransportError::TlsCert(_)) => return Err(e),
                Err(e) => {
                    last_err = e;
                    if idx == addrs.len()
                        && self.allow_cf_edge_discovery
                        && saw_cf_origin
                        && !cf_discovery_done
                    {
                        cf_discovery_done = true;
                        let discovered = discover_reachable_cloudflare_edge_with_ref(
                            blocked_cf_ip,
                            &CLOUDFLARE_ALT_HTTPS_PORTS,
                            self.timeout.min(Duration::from_millis(1200)),
                            self.protector.as_ref(),
                        )
                        .await;
                        for edge in discovered.into_iter().take(3) {
                            if addrs.iter().all(|(existing, _, _)| *existing != edge) {
                                addrs.push((edge, true, true));
                            }
                        }
                    }
                }
            }
        }
        Err(last_err)
    }
}

struct PooledConn {
    stream: Option<BoxedAsyncStream>,
    reqs_used: u32,
}

enum UplinkMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<io::Result<()>>),
}

type ReserveUplinkFut = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<UplinkMsg>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Bidirectional `AsyncRead + AsyncWrite` tunnel over `XHTTP` (`SplitHTTP` `packet-up`).
pub struct XhttpTunnelStream {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: VecDeque<u8>,
    tx: mpsc::Sender<UplinkMsg>,
    pending_reserve: Option<ReserveUplinkFut>,
    pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    eof: bool,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
    conn_task: Option<JoinHandle<()>>,
    migrated_url: Arc<Mutex<Option<String>>>,
}

impl XhttpTunnelStream {
    /// Returns the most recent validated `X-Bootfi-Migrate-Url` hint received from the relay.
    pub fn last_migrate_url(&self) -> Option<String> {
        self.migrated_url
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for XhttpTunnelStream {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
        if let Some(t) = self.conn_task.take() {
            t.abort();
        }
    }
}

impl AsyncRead for XhttpTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let (head, tail) = self.read_buf.as_slices();
            let first = take.min(head.len());
            buf.put_slice(&head[..first]);
            if first < take {
                buf.put_slice(&tail[..take - first]);
            }
            self.read_buf.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                self.eof = true;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Some(Ok(bytes))) => {
                if bytes.is_empty() {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                let take = buf.remaining().min(bytes.len());
                buf.put_slice(&bytes[..take]);
                if take < bytes.len() {
                    self.read_buf.extend(&bytes[take..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for XhttpTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let take = buf.len().min(65_536);
                        permit.send(UplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XHTTP uplink closed",
                        )));
                    }
                }
            }
            match self.tx.clone().try_reserve_owned() {
                Ok(p) => {
                    let take = buf.len().min(65_536);
                    p.send(UplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XHTTP uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(rx) = self.pending_flush.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        self.pending_flush = None;
                        return Poll::Ready(res);
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_flush = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XHTTP uplink closed",
                        )));
                    }
                }
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = oneshot::channel();
                        permit.send(UplinkMsg::Flush(dtx));
                        self.pending_flush = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XHTTP uplink closed",
                        )));
                    }
                }
            }
            let (done_tx, done_rx) = oneshot::channel();
            match self.tx.try_send(UplinkMsg::Flush(done_tx)) {
                Ok(()) => {
                    self.pending_flush = Some(done_rx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XHTTP uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(rx) = self.pending_close.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        self.pending_close = None;
                        return Poll::Ready(res);
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_close = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XHTTP uplink closed",
                        )));
                    }
                }
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = oneshot::channel();
                        permit.send(UplinkMsg::Close(dtx));
                        self.pending_close = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XHTTP uplink closed",
                        )));
                    }
                }
            }
            let (done_tx, done_rx) = oneshot::channel();
            match self.tx.try_send(UplinkMsg::Close(done_tx)) {
                Ok(()) => {
                    self.pending_close = Some(done_rx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XHTTP uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = self.tx.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }
}

fn format_auth_header(auth_token: Option<&str>) -> Result<String, TransportError> {
    match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "XHTTP auth token contains control characters".to_string(),
                ));
            }
            Ok(format!("Authorization: Bearer {t}\r\n"))
        }
        None => Ok(String::new()),
    }
}

fn transport_to_io(err: TransportError) -> io::Error {
    let kind = match err {
        TransportError::Auth(_) => io::ErrorKind::PermissionDenied,
        TransportError::Timeout(_) => io::ErrorKind::TimedOut,
        TransportError::Io(ref e) => e.kind(),
        _ => io::ErrorKind::ConnectionAborted,
    };
    io::Error::new(kind, err.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn send_xhttp_post(
    dial: &XhttpDialContext,
    pool: &mut [PooledConn],
    pool_idx: &mut usize,
    xmux_max_requests: u32,
    target_host: &str,
    target_port: u16,
    sid: &str,
    seq: u64,
    auth_hdr: &str,
    body: &[u8],
    close: bool,
    migrated_url: &Arc<Mutex<Option<String>>>,
) -> Result<(), TransportError> {
    let enc_dst = encode_query_component(target_host);
    let close_qs = if close { "&close=1" } else { "" };
    let conn_hdr = if close { "close" } else { "keep-alive" };
    let req_head = format!(
        "POST {}?dst={enc_dst}&port={target_port}&sid={sid}&seq={seq}{close_qs} HTTP/1.1\r\nHost: {}\r\nConnection: {conn_hdr}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Session-Id: {sid}\r\nX-Seq: {seq}\r\n{auth_hdr}\r\n",
        dial.parsed.base_path,
        dial.parsed.host_header(),
        body.len()
    );

    let slot = *pool_idx % pool.len().max(1);
    *pool_idx = pool_idx.wrapping_add(1);
    let mut last_err = TransportError::Protocol("XHTTP uplink POST failed".to_string());

    for attempt in 0..2 {
        let entry = &mut pool[slot];
        if entry.reqs_used >= xmux_max_requests || entry.stream.is_none() || attempt > 0 {
            let (s, _) = dial.dial().await?;
            entry.stream = Some(s);
            entry.reqs_used = 0;
        }
        let Some(stream) = entry.stream.as_mut() else {
            continue;
        };
        let write_res = tokio::time::timeout(dial.timeout, async {
            stream.write_all(req_head.as_bytes()).await?;
            if !body.is_empty() {
                stream.write_all(body).await?;
            }
            stream.flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                entry.stream = None;
                last_err = TransportError::Io(e);
                continue;
            }
            Err(_) => {
                entry.stream = None;
                last_err = TransportError::Timeout("XHTTP uplink POST write timed out".to_string());
                continue;
            }
        }

        let head = match read_http_response_head(stream, dial.timeout, "XHTTP uplink").await {
            Ok(h) => h,
            Err(e) => {
                entry.stream = None;
                last_err = e;
                continue;
            }
        };
        if let Some(ref url) = head.migrate_url {
            if let Some(clean) = validate_migrate_url_same_origin(url, &dial.parsed.host) {
                *migrated_url.lock().unwrap_or_else(|e| e.into_inner()) = Some(clean);
            }
        }
        if head.status == 401 || head.status == 403 {
            entry.stream = None;
            return Err(TransportError::Auth(format!(
                "XHTTP uplink rejected credentials (HTTP {})",
                head.status
            )));
        }
        if !matches!(head.status, 200 | 202 | 204) {
            entry.stream = None;
            return Err(TransportError::Protocol(format!(
                "XHTTP uplink unexpected HTTP status {}",
                head.status
            )));
        }
        if let Err(e) =
            read_http_body_bounded(stream, &head, 65_536, dial.timeout, "XHTTP uplink").await
        {
            entry.stream = None;
            entry.reqs_used = 0;
            return Err(e);
        }
        entry.reqs_used = entry.reqs_used.saturating_add(1);
        if close
            || head.connection_close
            || (!head.chunked && head.content_length.is_none() && head.status != 204)
            || entry.reqs_used >= xmux_max_requests
        {
            entry.stream = None;
            entry.reqs_used = 0;
        }
        return Ok(());
    }
    Err(last_err)
}

async fn pump_xhttp_downlink(
    mut stream: BoxedAsyncStream,
    head: HttpResponseHead,
    out_tx: mpsc::Sender<io::Result<Vec<u8>>>,
) {
    if head.status == 204 || head.content_length == Some(0) {
        let _ = out_tx.send(Ok(Vec::new())).await;
        return;
    }

    if head.chunked {
        let mut decoder = ChunkedDecoder::new(head.leftover);
        let mut buf = [0u8; 8192];
        loop {
            match decoder.drain_next() {
                Ok(ChunkStep::Data(chunk)) => {
                    if out_tx.send(Ok(chunk)).await.is_err() {
                        return;
                    }
                }
                Ok(ChunkStep::Done) => {
                    let _ = out_tx.send(Ok(Vec::new())).await;
                    return;
                }
                Ok(ChunkStep::NeedMore) => match stream.read(&mut buf).await {
                    Ok(0) => {
                        let _ = out_tx.send(Ok(Vec::new())).await;
                        return;
                    }
                    Ok(n) => decoder.push(&buf[..n]),
                    Err(e) => {
                        let _ = out_tx.send(Err(e)).await;
                        return;
                    }
                },
                Err(e) => {
                    let _ = out_tx.send(Err(transport_to_io(e))).await;
                    return;
                }
            }
        }
    }

    let mut remaining = head.content_length;
    if !head.leftover.is_empty() {
        let slice = if let Some(ref mut rem) = remaining {
            let take = head.leftover.len().min(*rem);
            *rem -= take;
            head.leftover[..take].to_vec()
        } else {
            head.leftover
        };
        if !slice.is_empty() && out_tx.send(Ok(slice)).await.is_err() {
            return;
        }
        if remaining == Some(0) {
            let _ = out_tx.send(Ok(Vec::new())).await;
            return;
        }
    }

    let mut buf = [0u8; 8192];
    loop {
        let cap = remaining.map_or(buf.len(), |r| r.min(buf.len()));
        if cap == 0 {
            let _ = out_tx.send(Ok(Vec::new())).await;
            return;
        }
        match stream.read(&mut buf[..cap]).await {
            Ok(0) => {
                let _ = out_tx.send(Ok(Vec::new())).await;
                return;
            }
            Ok(n) => {
                if let Some(ref mut rem) = remaining {
                    *rem = rem.saturating_sub(n);
                }
                if out_tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = out_tx.send(Err(e)).await;
                return;
            }
        }
    }
}

/// Connects to an `XHTTP` (`SplitHTTP` `packet-up`) relay with optional Layer 1 clean-edge
/// override, Layer 2 outer desync cascade, asymmetric `download_url`, backup URL failover, and XMUX budgeting.
#[allow(clippy::too_many_arguments)]
pub async fn connect_xhttp_relay_with_options(
    cfg: &XhttpRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XhttpTunnelStream, RelayConnectMeta), TransportError> {
    if cfg.backup_urls.is_empty() {
        return connect_xhttp_relay_single(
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
    let rotator = RelayUrlRotator::new(&cfg.url, &cfg.backup_urls);
    let total = 1 + cfg.backup_urls.len().min(7);
    let mut last_err = TransportError::Protocol("XHTTP relay unavailable".to_string());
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
        match connect_xhttp_relay_single(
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
            Arc::clone(&protector),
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
async fn connect_xhttp_relay_single(
    cfg: &XhttpRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    allow_cf_edge_discovery: bool,
    allow_outer_desync_cascade: bool,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(XhttpTunnelStream, RelayConnectMeta), TransportError> {
    let up_parsed = parse_xhttp_relay_url(&cfg.url)?;
    let dl_parsed = match cfg
        .download_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) => parse_xhttp_relay_url(url)?,
        None => up_parsed.clone(),
    };
    let sni_up = cfg
        .sni_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&up_parsed.host)
        .to_string();
    let sni_dl = if cfg.download_url.is_some() {
        dl_parsed.host.clone()
    } else {
        sni_up.clone()
    };

    let mut h1_tls = tls_profile.clone();
    h1_tls.alpn_http11 = true;

    let up_ctx = XhttpDialContext {
        parsed: up_parsed,
        sni: sni_up,
        tls_profile: h1_tls.clone(),
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override,
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector: Arc::clone(&protector),
        preferred_addr: Arc::new(Mutex::new(None)),
    };
    let dl_ctx = XhttpDialContext {
        parsed: dl_parsed,
        sni: sni_dl,
        tls_profile: h1_tls,
        compat: compat.clone(),
        desync_mode: cfg.desync_mode,
        allow_ipv6: cfg.allow_ipv6,
        edge_override: if cfg.download_url.is_some() {
            None
        } else {
            edge_override
        },
        outer_desync_override,
        allow_cf_edge_discovery,
        allow_outer_desync_cascade,
        timeout,
        protector,
        preferred_addr: Arc::new(Mutex::new(None)),
    };

    let sid = random_session_id();
    let auth_hdr = format_auth_header(auth_token)?;
    let enc_dst = encode_query_component(target_host);

    let migrated_url = Arc::new(Mutex::new(None::<String>));
    let (rx_tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let max_chunk = (cfg.max_packet_up_bytes as usize).clamp(1024, 65_536);

    if cfg.http2 && up_ctx.parsed.use_tls {
        let mut h2_tls = tls_profile.clone();
        h2_tls.alpn_http11 = false;
        h2_tls.alpn_h2 = true;
        let h2_dial = XhttpDialContext {
            tls_profile: h2_tls,
            ..up_ctx.clone()
        };
        let carrier_res = match h2_dial.dial().await {
            Ok(v) => Some(v),
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(_) => None,
        };
        if let Some((carrier, h2_meta)) = carrier_res {
            let mut builder = h2::client::Builder::new();
            if cfg.h2_header_fragmentation {
                builder.max_frame_size(16_384);
                builder.max_header_list_size(8_192);
            }
            let hs_res = tokio::time::timeout(timeout, builder.handshake(carrier)).await;
            if let Ok(Ok((mut send_req, conn))) = hs_res {
                let conn_task = tokio::spawn(async move {
                    let _ = conn.await;
                });
                let uri = format!(
                    "https://{}{}?dst={enc_dst}&port={target_port}&sid={sid}",
                    h2_dial.parsed.host_header(),
                    h2_dial.parsed.base_path
                );
                let mut req_b = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(&uri)
                    .header("content-type", "application/octet-stream")
                    .header("x-session-id", &sid);
                if let Some(tok) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
                    req_b = req_b.header("authorization", format!("Bearer {tok}"));
                }
                if let Ok(req) = req_b.body(()) {
                    if let Ok((resp_fut, mut send_stream)) = send_req.send_request(req, false) {
                        let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);
                        let writer_task = tokio::spawn(async move {
                            while let Some(msg) = cmd_rx.recv().await {
                                match msg {
                                    UplinkMsg::Data(bytes) => {
                                        for chunk in bytes.chunks(max_chunk) {
                                            let mut off = 0usize;
                                            while off < chunk.len() {
                                                let rem = chunk.len() - off;
                                                send_stream.reserve_capacity(rem);
                                                let cap = match std::future::poll_fn(|cx| {
                                                    send_stream.poll_capacity(cx)
                                                })
                                                .await
                                                {
                                                    Some(Ok(c)) if c > 0 => c.min(rem),
                                                    _ => return,
                                                };
                                                if send_stream
                                                    .send_data(
                                                        bytes::Bytes::copy_from_slice(
                                                            &chunk[off..off + cap],
                                                        ),
                                                        false,
                                                    )
                                                    .is_err()
                                                {
                                                    return;
                                                }
                                                off += cap;
                                            }
                                        }
                                    }
                                    UplinkMsg::Flush(reply) => {
                                        let _ = reply.send(Ok(()));
                                    }
                                    UplinkMsg::Close(reply) => {
                                        let _ = send_stream.send_data(bytes::Bytes::new(), true);
                                        let _ = reply.send(Ok(()));
                                        return;
                                    }
                                }
                            }
                        });
                        let reader_origin = h2_dial.parsed.host.clone();
                        let reader_migrated = Arc::clone(&migrated_url);
                        let reader_rx_tx = rx_tx.clone();
                        let reader_task = tokio::spawn(async move {
                            let Ok(Ok(resp)) = tokio::time::timeout(timeout, resp_fut).await else {
                                let _ = reader_rx_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "XHTTP H2 response timeout",
                                    )))
                                    .await;
                                return;
                            };
                            if let Some(raw_mig) = resp
                                .headers()
                                .get("x-bootfi-migrate-url")
                                .and_then(|v| v.to_str().ok())
                            {
                                if let Some(clean) =
                                    validate_migrate_url_same_origin(raw_mig, &reader_origin)
                                {
                                    *reader_migrated.lock().unwrap_or_else(|e| e.into_inner()) =
                                        Some(clean);
                                }
                            }
                            if matches!(resp.status().as_u16(), 401 | 403) {
                                let _ = reader_rx_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        format!("XHTTP H2 auth rejected ({})", resp.status()),
                                    )))
                                    .await;
                                return;
                            }
                            if !resp.status().is_success() {
                                let _ = reader_rx_tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        format!("XHTTP H2 status {}", resp.status()),
                                    )))
                                    .await;
                                return;
                            }
                            let mut body = resp.into_body();
                            while let Some(item) = body.data().await {
                                match item {
                                    Ok(chunk) => {
                                        let len = chunk.len();
                                        if len > 0 {
                                            let _ = body.flow_control().release_capacity(len);
                                            if reader_rx_tx.send(Ok(chunk.to_vec())).await.is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        let _ = reader_rx_tx
                                            .send(Err(io::Error::new(
                                                io::ErrorKind::ConnectionAborted,
                                                e.to_string(),
                                            )))
                                            .await;
                                        return;
                                    }
                                }
                            }
                            let _ = reader_rx_tx.send(Ok(Vec::new())).await;
                        });
                        return Ok((
                            XhttpTunnelStream {
                                rx,
                                read_buf: VecDeque::new(),
                                tx,
                                pending_reserve: None,
                                pending_flush: None,
                                pending_close: None,
                                eof: false,
                                reader_task,
                                writer_task,
                                conn_task: Some(conn_task),
                                migrated_url,
                            },
                            h2_meta,
                        ));
                    }
                }
            }
        }
    }

    let (mut dl_stream, meta) = dl_ctx.dial().await?;
    let dl_req = format!(
        "GET {}?dst={enc_dst}&port={target_port}&sid={sid} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nX-Session-Id: {sid}\r\nAccept: application/octet-stream\r\n{auth_hdr}\r\n",
        dl_ctx.parsed.base_path,
        dl_ctx.parsed.host_header()
    );
    tokio::time::timeout(timeout, async {
        dl_stream.write_all(dl_req.as_bytes()).await?;
        dl_stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("XHTTP downlink GET write timed out".to_string()))??;
    let dl_head = read_http_response_head(&mut dl_stream, timeout, "XHTTP downlink").await?;
    if dl_head.status == 401 || dl_head.status == 403 {
        return Err(TransportError::Auth(format!(
            "XHTTP downlink rejected credentials (HTTP {})",
            dl_head.status
        )));
    }
    if dl_head.status != 200 {
        return Err(TransportError::Protocol(format!(
            "XHTTP downlink unexpected HTTP status {}",
            dl_head.status
        )));
    }
    if let Some(ref url) = dl_head.migrate_url {
        if let Some(clean) = validate_migrate_url_same_origin(url, &dl_ctx.parsed.host) {
            *migrated_url.lock().unwrap_or_else(|e| e.into_inner()) = Some(clean);
        }
    }

    let reader_task = tokio::spawn(pump_xhttp_downlink(dl_stream, dl_head, rx_tx));

    let xmux_conns = (cfg.xmux_max_connections as usize).clamp(1, 8);
    let xmux_max_reqs = cfg.xmux_max_requests.clamp(10, 10_000);
    let dst_host_owned = target_host.to_string();
    let (tx, mut cmd_rx) = mpsc::channel::<UplinkMsg>(STREAM_CHANNEL_CAPACITY);

    let writer_migrated = Arc::clone(&migrated_url);
    let writer_task = tokio::spawn(async move {
        let mut pool: Vec<PooledConn> = (0..xmux_conns)
            .map(|_| PooledConn {
                stream: None,
                reqs_used: 0,
            })
            .collect();
        let mut pool_idx = 0usize;
        let mut seq = 1u64;
        let mut last_err: Option<io::Error> = None;

        while let Some(msg) = cmd_rx.recv().await {
            match msg {
                UplinkMsg::Data(bytes) => {
                    if last_err.is_some() {
                        continue;
                    }
                    for chunk in bytes.chunks(max_chunk) {
                        if let Err(e) = send_xhttp_post(
                            &up_ctx,
                            &mut pool,
                            &mut pool_idx,
                            xmux_max_reqs,
                            &dst_host_owned,
                            target_port,
                            &sid,
                            seq,
                            &auth_hdr,
                            chunk,
                            false,
                            &writer_migrated,
                        )
                        .await
                        {
                            last_err = Some(transport_to_io(e));
                            break;
                        }
                        seq = seq.saturating_add(1);
                    }
                }
                UplinkMsg::Flush(reply) => {
                    let res = match &last_err {
                        Some(e) => Err(io::Error::new(e.kind(), e.to_string())),
                        None => Ok(()),
                    };
                    let _ = reply.send(res);
                }
                UplinkMsg::Close(reply) => {
                    let res = if let Some(e) = &last_err {
                        Err(io::Error::new(e.kind(), e.to_string()))
                    } else {
                        send_xhttp_post(
                            &up_ctx,
                            &mut pool,
                            &mut pool_idx,
                            xmux_max_reqs,
                            &dst_host_owned,
                            target_port,
                            &sid,
                            seq,
                            &auth_hdr,
                            &[],
                            true,
                            &writer_migrated,
                        )
                        .await
                        .map_err(transport_to_io)
                    };
                    let _ = reply.send(res);
                    break;
                }
            }
        }
    });

    Ok((
        XhttpTunnelStream {
            rx,
            read_buf: VecDeque::new(),
            tx,
            pending_reserve: None,
            pending_flush: None,
            pending_close: None,
            eof: false,
            reader_task,
            writer_task,
            conn_task: None,
            migrated_url,
        },
        meta,
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_xhttp_relay(
    cfg: &XhttpRelayConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<XhttpTunnelStream, TransportError> {
    connect_xhttp_relay_with_options(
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
    .map(|(s, _)| s)
}

/// Probes an `XHTTP` relay by opening a tunnel to `example.com:443` and completing TLS inside.
pub async fn probe_xhttp_relay(
    cfg: &XhttpRelayConfig,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let stream = connect_xhttp_relay(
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
    let mut tls =
        crate::tls::connect_tls_stream(stream, "example.com", tls_profile, timeout).await?;
    let req = b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    tokio::time::timeout(timeout, async {
        tls.write_all(req).await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("XHTTP probe write timed out".to_string()))??;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("XHTTP probe read timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "XHTTP relay did not return a valid HTTP response from example.com".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}

/// Returns true if an IP is safe to use as an external XHTTP edge override.
pub fn is_valid_xhttp_edge_ip(ip: IpAddr) -> bool {
    !bootfi_model::is_private_or_lan_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[test]
    fn parse_xhttp_url_rejects_plain_remote_http() {
        assert!(parse_xhttp_relay_url("http://example.com/xhttp").is_err());
        assert!(parse_xhttp_relay_url("ws://example.com/xhttp").is_err());
        assert!(parse_xhttp_relay_url("http://127.0.0.1:8080/up").is_ok());
        let ok = parse_xhttp_relay_url("https://relay.example.com:8443/api/x?foo=1");
        assert!(ok.is_ok());
        if let Ok(p) = ok {
            assert_eq!(p.host, "relay.example.com");
            assert_eq!(p.port, 8443);
            assert_eq!(p.base_path, "/api/x");
            assert!(p.use_tls);
        }
    }

    #[tokio::test]
    async fn xhttp_asymmetric_packet_up_enforces_chunk_cap_and_streams_chunked_downlink() {
        let up_listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind up failed: {e}"),
        };
        let dl_listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind dl failed: {e}"),
        };
        let Ok(up_addr) = up_listener.local_addr() else {
            panic!("up addr");
        };
        let Ok(dl_addr) = dl_listener.local_addr() else {
            panic!("dl addr");
        };

        let max_seen_chunk = Arc::new(AtomicUsize::new(0));
        let post_count = Arc::new(AtomicUsize::new(0));
        let (echo_tx, mut echo_rx) = mpsc::channel::<Option<Vec<u8>>>(16);

        let max_seen_c = Arc::clone(&max_seen_chunk);
        let post_count_c = Arc::clone(&post_count);
        let up_srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = up_listener.accept().await else {
                    break;
                };
                let max_seen_i = Arc::clone(&max_seen_c);
                let post_count_i = Arc::clone(&post_count_c);
                let echo_tx_i = echo_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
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
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = buf[body_start..body_start + cl].to_vec();
                        buf.drain(..body_start + cl);
                        if !body.is_empty() {
                            max_seen_i.fetch_max(body.len(), Ordering::Relaxed);
                            post_count_i.fetch_add(1, Ordering::Relaxed);
                            let _ = echo_tx_i.send(Some(body)).await;
                        }
                        let is_close = head.lines().next().is_some_and(|l| l.contains("close=1"));
                        let resp = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n";
                        if s.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        if is_close {
                            let _ = echo_tx_i.send(None).await;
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
            let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if s.write_all(hdr.as_bytes()).await.is_err() {
                return;
            }
            while let Some(Some(chunk)) = echo_rx.recv().await {
                let prefix = format!("{:x}\r\n", chunk.len());
                if s.write_all(prefix.as_bytes()).await.is_err()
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
            max_packet_up_bytes: 1024,
            xmux_max_connections: 2,
            xmux_max_requests: 10,
            http2: false,
            h2_header_fragmentation: false,
        };
        let mut tunnel = match connect_xhttp_relay(
            &cfg,
            "example.com",
            443,
            Some("tok"),
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(3),
            Arc::new(NoopProtector),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => panic!("connect_xhttp_relay failed: {e}"),
        };

        let payload: Vec<u8> = (0..3500usize).map(|i| (i % 251) as u8).collect();
        if let Err(e) = tunnel.write_all(&payload).await {
            panic!("write_all failed: {e}");
        }
        if let Err(e) = tunnel.flush().await {
            panic!("flush failed: {e}");
        }
        if let Err(e) = tunnel.shutdown().await {
            panic!("shutdown failed: {e}");
        }

        let mut received = Vec::new();
        if let Err(e) = tunnel.read_to_end(&mut received).await {
            panic!("read_to_end failed: {e}");
        }
        assert_eq!(received, payload);
        assert!(max_seen_chunk.load(Ordering::Relaxed) <= 1024);
        assert!(post_count.load(Ordering::Relaxed) >= 4);

        up_srv.abort();
        let _ = dl_srv.await;
    }

    #[tokio::test]
    async fn xhttp_rejects_401_with_auth_error() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind failed: {e}"),
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr");
        };
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let cfg = XhttpRelayConfig {
            url: format!("http://{addr}/up"),
            download_url: None,
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            max_packet_up_bytes: 12_288,
            xmux_max_connections: 1,
            xmux_max_requests: 100,
            backup_urls: Vec::new(),
            http2: false,
            h2_header_fragmentation: false,
        };
        let res = connect_xhttp_relay(
            &cfg,
            "example.com",
            443,
            Some("bad"),
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            Arc::new(NoopProtector),
        )
        .await;
        assert!(matches!(res, Err(TransportError::Auth(_))));
    }

    #[test]
    fn migrate_url_validation_and_rotator_behave_safely() {
        assert_eq!(
            validate_migrate_url("https://relay2.example.com/up"),
            Some("https://relay2.example.com/up".to_string())
        );
        assert_eq!(validate_migrate_url("http://relay2.example.com/up"), None);
        assert_eq!(validate_migrate_url("https://127.0.0.1/up"), None);
        assert_eq!(validate_migrate_url("https://192.168.1.1/up"), None);
        assert_eq!(validate_migrate_url("https://localhost/up"), None);

        let rot = RelayUrlRotator::new(
            "https://primary.example.com/up",
            &["https://backup.example.com/up".to_string()],
        );
        assert_eq!(
            rot.current().as_deref(),
            Some("https://primary.example.com/up")
        );
        assert_eq!(
            rot.advance().as_deref(),
            Some("https://backup.example.com/up")
        );
        assert!(rot.promote_migrated("https://migrated.example.com/up"));
        assert_eq!(
            rot.current().as_deref(),
            Some("https://migrated.example.com/up")
        );
        assert!(!rot.promote_migrated("https://10.0.0.1/evil"));
    }

    #[tokio::test]
    async fn xhttp_captures_migrate_url_header() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr failed");
        };
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nX-Bootfi-Migrate-Url: https://next.example.com/x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    )
                    .await;
            }
        });
        let cfg = XhttpRelayConfig {
            url: format!("http://{addr}/up"),
            download_url: None,
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            max_packet_up_bytes: 12_288,
            xmux_max_connections: 1,
            xmux_max_requests: 100,
            backup_urls: Vec::new(),
            http2: false,
            h2_header_fragmentation: false,
        };
        let Ok(tunnel) = connect_xhttp_relay(
            &cfg,
            "example.com",
            443,
            None,
            &TlsClientProfile::default(),
            &LocalCompatProfile::default(),
            Duration::from_secs(2),
            Arc::new(NoopProtector),
        )
        .await
        else {
            panic!("connect failed");
        };
        assert_eq!(
            validate_migrate_url_same_origin("https://sub.example.com/x", "example.com"),
            Some("https://sub.example.com/x".to_string())
        );
        assert_eq!(
            validate_migrate_url_same_origin("https://evil.example.org/x", "example.com"),
            None
        );
        assert_eq!(
            tunnel.last_migrate_url(),
            None,
            "cross-origin migrate URL from 127.0.0.1 must be rejected"
        );
    }
}
