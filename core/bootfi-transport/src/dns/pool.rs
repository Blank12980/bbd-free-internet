use crate::error::TransportError;
use crate::local_compat::DesyncFirstWriteStream;
use crate::socket::{connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::LocalCompatProfile;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::resolvers::validate_dns_wire_response;

const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(45);
const MAX_IDLE_PER_KEY: usize = 2;
const MAX_TOTAL_IDLE: usize = 16;
const MAX_DOH_HEADERS_BYTES: usize = 16_384;
const MAX_DOH_BODY_BYTES: usize = 65_536;

/// Pool partition key separating plain vs desync-wrapped DoH upstream TLS connections.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DohPoolKey {
    pub server: SocketAddr,
    pub host_header: String,
    pub use_desync: bool,
}

enum PooledDohStream {
    Plain(Box<TlsStream<TcpStream>>),
    Desync(Box<TlsStream<DesyncFirstWriteStream>>),
}

impl PooledDohStream {
    async fn exchange_doh_post(
        &mut self,
        host_header: &str,
        path: &str,
        query: &[u8],
        timeout: Duration,
    ) -> Result<(Vec<u8>, bool /* keep_alive_ok */), TransportError> {
        match self {
            Self::Plain(tls) => {
                exchange_keepalive_doh_over_stream(tls, host_header, path, query, timeout).await
            }
            Self::Desync(tls) => {
                exchange_keepalive_doh_over_stream(tls, host_header, path, query, timeout).await
            }
        }
    }
}

struct IdleEntry {
    stream: PooledDohStream,
    idle_since: Instant,
}

#[derive(Default)]
struct PoolInner {
    buckets: HashMap<DohPoolKey, VecDeque<IdleEntry>>,
    total_idle: usize,
}

impl PoolInner {
    fn prune_expired(&mut self, now: Instant, ttl: Duration) {
        let mut removed = 0usize;
        self.buckets.retain(|_, q| {
            let before = q.len();
            q.retain(|e| now.saturating_duration_since(e.idle_since) <= ttl);
            removed = removed.saturating_add(before.saturating_sub(q.len()));
            !q.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn take(&mut self, key: &DohPoolKey, now: Instant, ttl: Duration) -> Option<PooledDohStream> {
        self.prune_expired(now, ttl);
        let q = self.buckets.get_mut(key)?;
        let entry = q.pop_back()?;
        self.total_idle = self.total_idle.saturating_sub(1);
        if q.is_empty() {
            self.buckets.remove(key);
        }
        Some(entry.stream)
    }

    fn put(&mut self, key: DohPoolKey, stream: PooledDohStream, now: Instant, ttl: Duration) {
        self.prune_expired(now, ttl);
        if self.total_idle >= MAX_TOTAL_IDLE {
            if let Some(oldest_key) = self
                .buckets
                .iter()
                .filter_map(|(k, q)| q.front().map(|e| (e.idle_since, k.clone())))
                .min_by_key(|(ts, _)| *ts)
                .map(|(_, k)| k)
            {
                if let Some(q) = self.buckets.get_mut(&oldest_key) {
                    if q.pop_front().is_some() {
                        self.total_idle = self.total_idle.saturating_sub(1);
                    }
                    if q.is_empty() {
                        self.buckets.remove(&oldest_key);
                    }
                }
            }
        }
        let q = self.buckets.entry(key).or_default();
        while q.len() >= MAX_IDLE_PER_KEY {
            if q.pop_front().is_some() {
                self.total_idle = self.total_idle.saturating_sub(1);
            }
        }
        q.push_back(IdleEntry {
            stream,
            idle_since: now,
        });
        self.total_idle = self.total_idle.saturating_add(1);
    }
}

/// Bounded HTTP/1.1 keep-alive TLS connection pool for low-TTFB DoH resolution.
#[derive(Default)]
pub struct DohConnectionPool {
    inner: Mutex<PoolInner>,
}

impl DohConnectionPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn idle_count(&self) -> usize {
        self.inner.lock().total_idle
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.buckets.clear();
        g.total_idle = 0;
    }

    /// Resolves `query` over a pooled keep-alive DoH connection, transparently opening one fresh
    /// connection if a reused stream was closed or reset by the remote server.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_doh(
        &self,
        server: SocketAddr,
        host_header: &str,
        path: &str,
        query: &[u8],
        tls_profile: &TlsClientProfile,
        compat: Option<&LocalCompatProfile>,
        timeout: Duration,
        protector: &dyn SocketProtector,
    ) -> Result<Vec<u8>, TransportError> {
        validate_doh_request_parts(host_header, path)?;
        let key = DohPoolKey {
            server,
            host_header: host_header.to_ascii_lowercase(),
            use_desync: compat.is_some(),
        };

        let maybe_pooled = self
            .inner
            .lock()
            .take(&key, Instant::now(), DEFAULT_IDLE_TTL);
        if let Some(mut pooled) = maybe_pooled {
            match pooled
                .exchange_doh_post(host_header, path, query, timeout)
                .await
            {
                Ok((wire, keep_alive_ok)) => {
                    if keep_alive_ok {
                        self.inner
                            .lock()
                            .put(key, pooled, Instant::now(), DEFAULT_IDLE_TTL);
                    }
                    return Ok(wire);
                }
                Err(e @ TransportError::TlsCert(_)) => return Err(e),
                Err(_) => {
                    // Drop stale pooled stream and retry once on a fresh TLS connection.
                }
            }
        }

        let sni = sni_from_host_header(host_header);
        let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
        let mut fresh = match compat {
            Some(c) => {
                let desync = DesyncFirstWriteStream::new(tcp, c.clone());
                let tls = connect_tls_stream(desync, sni, tls_profile, timeout).await?;
                PooledDohStream::Desync(Box::new(tls))
            }
            None => {
                let tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
                PooledDohStream::Plain(Box::new(tls))
            }
        };
        let (wire, keep_alive_ok) = fresh
            .exchange_doh_post(host_header, path, query, timeout)
            .await?;
        if keep_alive_ok {
            self.inner
                .lock()
                .put(key, fresh, Instant::now(), DEFAULT_IDLE_TTL);
        }
        Ok(wire)
    }
}

fn validate_doh_request_parts(host_header: &str, path: &str) -> Result<(), TransportError> {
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
    Ok(())
}

fn sni_from_host_header(host_header: &str) -> &str {
    if let Some(rest) = host_header.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_header)
    } else {
        host_header.split(':').next().unwrap_or(host_header)
    }
}

async fn read_crlf_line<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    max_len: usize,
) -> Result<String, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout("DoH line read timed out".into()));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut byte))
            .await
            .map_err(|_| TransportError::Timeout("DoH line read timed out".into()))??;
        if n == 0 {
            return Err(TransportError::Protocol("DoH unexpected EOF".into()));
        }
        line.push(byte[0]);
        if line.len() > max_len {
            return Err(TransportError::Protocol("DoH line exceeded bound".into()));
        }
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return String::from_utf8(line)
                .map_err(|_| TransportError::Protocol("DoH invalid UTF-8 line".into()));
        }
    }
}

async fn read_exact_bounded<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    len: usize,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; len];
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        return Err(TransportError::Timeout("DoH body read timed out".into()));
    }
    tokio::time::timeout(rem, stream.read_exact(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("DoH body read timed out".into()))??;
    Ok(buf)
}

async fn read_chunked_body_stream<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::with_capacity(512);
    loop {
        let size_line = read_crlf_line(stream, deadline, 128).await?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| TransportError::Protocol("invalid DoH chunk size".into()))?;
        if chunk_len == 0 {
            // Drain optional trailer lines until empty line.
            loop {
                let trailer = read_crlf_line(stream, deadline, 1024).await?;
                if trailer.is_empty() {
                    return Ok(out);
                }
            }
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_BODY_BYTES {
            return Err(TransportError::Protocol(
                "DoH chunked response exceeded limit".into(),
            ));
        }
        let chunk = read_exact_bounded(stream, deadline, chunk_len).await?;
        let crlf = read_exact_bounded(stream, deadline, 2).await?;
        if crlf != b"\r\n" {
            return Err(TransportError::Protocol("malformed DoH chunk CRLF".into()));
        }
        out.extend_from_slice(&chunk);
    }
}

/// Sends one HTTP/1.1 keep-alive DoH POST request and reads the exact framed response without
/// closing the stream when `Content-Length` or `Transfer-Encoding: chunked` is cleanly delimited.
pub async fn exchange_keepalive_doh_over_stream<S>(
    stream: &mut S,
    host_header: &str,
    path: &str,
    query: &[u8],
    timeout: Duration,
) -> Result<(Vec<u8>, bool), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req_head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        query.len()
    );
    let mut full = Vec::with_capacity(req_head.len() + query.len());
    full.extend_from_slice(req_head.as_bytes());
    full.extend_from_slice(query);

    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, async {
        stream.write_all(&full).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("DoH keep-alive write timed out".into()))??;

    // Read headers strictly byte-by-byte / line-by-line so we never over-read past headers.
    let status_line = read_crlf_line(stream, deadline, 512).await?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let mut total_hdr_bytes = status_line.len() + 2;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = status_line.starts_with("HTTP/1.0");
    loop {
        let line = read_crlf_line(stream, deadline, 4096).await?;
        total_hdr_bytes = total_hdr_bytes.saturating_add(line.len() + 2);
        if total_hdr_bytes > MAX_DOH_HEADERS_BYTES {
            return Err(TransportError::Protocol(
                "DoH headers exceeded limit".into(),
            ));
        }
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            let v = val.trim();
            if n.eq_ignore_ascii_case("content-length") {
                if let Ok(parsed) = v.parse::<usize>() {
                    content_length = Some(parsed);
                }
            } else if n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if n.eq_ignore_ascii_case("connection")
                && v.to_ascii_lowercase().contains("close")
            {
                server_close = true;
            }
        }
    }

    let (body, clean_framing) = if is_chunked {
        (read_chunked_body_stream(stream, deadline).await?, true)
    } else if let Some(len) = content_length {
        if len > MAX_DOH_BODY_BYTES {
            return Err(TransportError::Protocol(
                "DoH Content-Length exceeded limit".into(),
            ));
        }
        (read_exact_bounded(stream, deadline, len).await?, true)
    } else {
        let mut rest = Vec::with_capacity(1024);
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout("DoH read timed out".into()));
        }
        tokio::time::timeout(
            rem,
            stream
                .take(MAX_DOH_BODY_BYTES as u64)
                .read_to_end(&mut rest),
        )
        .await
        .map_err(|_| TransportError::Timeout("DoH read timed out".into()))??;
        (rest, false)
    };

    if !(200..=299).contains(&status) {
        return Err(TransportError::Protocol(format!(
            "DoH HTTP status {status}"
        )));
    }
    validate_dns_wire_response(query, &body)?;
    Ok((body, clean_framing && !server_close))
}
