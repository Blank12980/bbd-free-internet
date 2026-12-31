//! SplitHTTP (`XHTTP` `packet-up`) relay transport with STMS uplink chunk sizing,
//! optional asymmetric downlink streaming URL, and XMUX connection rotation budgets.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    dial_relay_stream, encode_query_component, resolve_relay_candidates, BoxedAsyncStream,
    RelayConnectMeta,
};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::url_http::*;

#[derive(Clone)]
pub(super) struct XhttpDialContext {
    pub(super) parsed: ParsedHttpRelayUrl,
    pub(super) sni: String,
    pub(super) tls_profile: TlsClientProfile,
    pub(super) compat: LocalCompatProfile,
    pub(super) desync_mode: TcpDesyncMode,
    pub(super) allow_ipv6: bool,
    pub(super) edge_override: Option<SocketAddr>,
    pub(super) outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    pub(super) allow_cf_edge_discovery: bool,
    pub(super) allow_outer_desync_cascade: bool,
    pub(super) timeout: Duration,
    pub(super) protector: Arc<dyn SocketProtector>,
    pub(super) preferred_addr: Arc<Mutex<Option<SocketAddr>>>,
}

impl XhttpDialContext {
    pub(super) async fn dial(
        &self,
    ) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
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
                crate::wss_relay::DialRelayStreamReq {
                    addr,
                    use_tls: self.parsed.use_tls,
                    sni: &self.sni,
                    tls_profile: &self.tls_profile,
                    compat: &self.compat,
                    desync_mode: self.desync_mode,
                    outer_desync_override: self.outer_desync_override,
                    allow_outer_desync_cascade: self.allow_outer_desync_cascade,
                    timeout: self.timeout,
                },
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

pub(super) struct PooledConn {
    pub(super) stream: Option<BoxedAsyncStream>,
    pub(super) reqs_used: u32,
}

pub(super) enum UplinkMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<io::Result<()>>),
}

pub(super) type ReserveUplinkFut = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<UplinkMsg>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

/// Bidirectional `AsyncRead + AsyncWrite` tunnel over `XHTTP` (`SplitHTTP` `packet-up`).
pub struct XhttpTunnelStream {
    pub(super) rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pub(super) read_buf: VecDeque<u8>,
    pub(super) tx: mpsc::Sender<UplinkMsg>,
    pub(super) pending_reserve: Option<ReserveUplinkFut>,
    pub(super) pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) eof: bool,
    pub(super) reader_task: JoinHandle<()>,
    pub(super) writer_task: JoinHandle<()>,
    pub(super) conn_task: Option<JoinHandle<()>>,
    pub(super) migrated_url: Arc<Mutex<Option<String>>>,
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

pub(super) fn format_auth_header(auth_token: Option<&str>) -> Result<String, TransportError> {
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

pub(super) fn transport_to_io(err: TransportError) -> io::Error {
    let kind = match err {
        TransportError::Auth(_) => io::ErrorKind::PermissionDenied,
        TransportError::Timeout(_) => io::ErrorKind::TimedOut,
        TransportError::Io(ref e) => e.kind(),
        _ => io::ErrorKind::ConnectionAborted,
    };
    io::Error::new(kind, err.to_string())
}

pub(super) struct XhttpPostReq<'a> {
    pub(super) target_host: &'a str,
    pub(super) target_port: u16,
    pub(super) sid: &'a str,
    pub(super) seq: u64,
    pub(super) auth_hdr: &'a str,
    pub(super) body: &'a [u8],
    pub(super) close: bool,
}

pub(super) async fn send_xhttp_post(
    dial: &XhttpDialContext,
    pool: &mut [PooledConn],
    pool_idx: &mut usize,
    xmux_max_requests: u32,
    req: XhttpPostReq<'_>,
    migrated_url: &Arc<Mutex<Option<String>>>,
) -> Result<(), TransportError> {
    let XhttpPostReq {
        target_host,
        target_port,
        sid,
        seq,
        auth_hdr,
        body,
        close,
    } = req;
    let enc_dst = encode_query_component(target_host);
    let close_qs = if close { "&close=1" } else { "" };
    let conn_hdr = if close { "close" } else { "keep-alive" };
    let post_target = dial.parsed.format_request_target(&format!(
        "dst={enc_dst}&port={target_port}&sid={sid}&seq={seq}{close_qs}"
    ));
    let req_head = format!(
        "POST {post_target} HTTP/1.1\r\nHost: {}\r\nConnection: {conn_hdr}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Session-Id: {sid}\r\nX-Seq: {seq}\r\n{auth_hdr}\r\n",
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

pub(super) async fn pump_xhttp_downlink(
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
