//! SplitHTTP (`XHTTP` `packet-up`) relay transport with STMS uplink chunk sizing,
//! optional asymmetric downlink streaming URL, and XMUX connection rotation budgets.

use crate::error::TransportError;
use crate::wss_relay::parse_authority;
use rand::RngCore;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) const MAX_HTTP_HEADER_BYTES: usize = 16_384;
pub(super) const STREAM_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRelayUrl {
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub base_query: Option<String>,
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

    pub(crate) fn format_request_target(&self, extra_query: &str) -> String {
        let extra = extra_query.trim().trim_start_matches('&');
        match (self.base_query.as_deref().filter(|q| !q.is_empty()), extra) {
            (Some(base), "") => format!("{}?{base}", self.base_path),
            (Some(base), ext) => format!("{}?{base}&{ext}", self.base_path),
            (None, "") => self.base_path.clone(),
            (None, ext) => format!("{}?{ext}", self.base_path),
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
    let no_frag = path_raw.split('#').next().unwrap_or("/xhttp");
    let (path_clean, base_query) = match no_frag.split_once('?') {
        Some((p, q)) => {
            let qt = q.trim();
            (p, (!qt.is_empty()).then(|| qt.to_string()))
        }
        None => (no_frag, None),
    };
    let base_path = if path_clean.is_empty() || path_clean == "/" {
        "/xhttp".to_string()
    } else {
        path_clean.to_string()
    };

    Ok(ParsedHttpRelayUrl {
        host,
        port,
        base_path,
        base_query,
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

/// Thread-safe `CensorLess` URL rotator over `[primary_url] + backup_urls` plus same-origin migrations.
#[derive(Debug, Default)]
pub struct RelayUrlRotator {
    origin_host: String,
    urls: Mutex<(Vec<String>, usize)>,
}

impl RelayUrlRotator {
    pub fn new(primary: &str, backups: &[String]) -> Self {
        let origin_host = parse_xhttp_relay_url(primary)
            .map(|p| p.host)
            .unwrap_or_default();
        let mut list = vec![primary.trim().to_string()];
        for b in backups {
            let t = b.trim();
            if !t.is_empty() && !list.iter().any(|x| x == t) {
                list.push(t.to_string());
            }
        }
        Self {
            origin_host,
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
        let Some(clean) = validate_migrate_url_same_origin(raw_url, &self.origin_host) else {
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

pub(super) enum ChunkStep {
    NeedMore,
    Data(Vec<u8>),
    Done,
}

pub(super) struct ChunkedDecoder {
    pub(super) buf: Vec<u8>,
    pub(super) pos: usize,
    pub(super) remaining: Option<usize>,
    pub(super) expect_chunk_crlf: bool,
    pub(super) in_trailers: bool,
    pub(super) done: bool,
}

impl ChunkedDecoder {
    pub(super) fn new(initial: Vec<u8>) -> Self {
        Self {
            buf: initial,
            pos: 0,
            remaining: None,
            expect_chunk_crlf: false,
            in_trailers: false,
            done: false,
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8]) {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    pub(super) fn drain_next(&mut self) -> Result<ChunkStep, TransportError> {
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
