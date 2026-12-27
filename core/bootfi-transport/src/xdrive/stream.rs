//! Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
//!
//! Maps a bidirectional TCP tunnel onto HTTP `PUT` / `GET` / optional `DELETE` object slots
//! rotating modulo `slot_count`, using compact `BXD1` sequence-numbered envelopes to prevent
//! stale or duplicate slot replays.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    dial_relay_stream, resolve_relay_candidates, BoxedAsyncStream, RelayConnectMeta,
};
use crate::xhttp::{read_http_body_bounded, read_http_response_head, ParsedHttpRelayUrl};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::codec_crypto::*;

#[derive(Clone)]
pub(super) struct XdriveDialContext {
    pub(super) sni_override: Option<String>,
    pub(super) tls_profile: TlsClientProfile,
    pub(super) compat: LocalCompatProfile,
    pub(super) desync_mode: TcpDesyncMode,
    pub(super) allow_ipv6: bool,
    pub(super) edge_override: Option<SocketAddr>,
    pub(super) outer_desync_override: Option<DesyncStrategy>,
    pub(super) allow_cf_edge_discovery: bool,
    pub(super) allow_outer_desync_cascade: bool,
    pub(super) timeout: Duration,
    pub(super) protector: Arc<dyn SocketProtector>,
    pub(super) preferred_addr: Arc<Mutex<Option<(String, u16, SocketAddr)>>>,
}

impl XdriveDialContext {
    pub(super) async fn dial(
        &self,
        parsed: &ParsedHttpRelayUrl,
    ) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
        let sni = self
            .sni_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&parsed.host);
        let preferred = self
            .preferred_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(h, p, _)| h == &parsed.host && *p == parsed.port)
            .map(|(_, _, sa)| *sa);
        let (mut addrs, saw_cf_origin, blocked_cf_ip) = resolve_relay_candidates(
            &parsed.host,
            parsed.port,
            self.allow_ipv6,
            preferred.or(self.edge_override),
            self.timeout,
            self.protector.as_ref(),
        )
        .await?;

        let mut last_err = TransportError::Protocol("XDRIVE storage unreachable".to_string());
        let mut idx = 0usize;
        let mut cf_discovery_done = false;
        while idx < addrs.len() && idx < 6 {
            let (addr, is_edge_override, is_cf_discovered) = addrs[idx];
            idx += 1;
            match dial_relay_stream(
                crate::wss_relay::DialRelayStreamReq {
                    addr,
                    use_tls: parsed.use_tls,
                    sni,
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
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some((parsed.host.clone(), parsed.port, addr));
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

/// Bidirectional `AsyncRead + AsyncWrite` tunnel over an `XDRIVE` ring-buffer object store.
pub struct XdriveTunnelStream {
    pub(super) rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pub(super) read_buf: VecDeque<u8>,
    pub(super) tx: mpsc::Sender<UplinkMsg>,
    pub(super) pending_reserve: Option<ReserveUplinkFut>,
    pub(super) pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) eof: bool,
    pub(super) reader_task: JoinHandle<()>,
    pub(super) writer_task: JoinHandle<()>,
}

impl Drop for XdriveTunnelStream {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl AsyncRead for XdriveTunnelStream {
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

impl AsyncWrite for XdriveTunnelStream {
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
                        let take = buf.len().min(32_768);
                        permit.send(UplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "XDRIVE uplink closed",
                        )));
                    }
                }
            }
            match self.tx.clone().try_reserve_owned() {
                Ok(p) => {
                    let take = buf.len().min(32_768);
                    p.send(UplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XDRIVE uplink closed",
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
                            "XDRIVE uplink closed",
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
                            "XDRIVE uplink closed",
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
                        "XDRIVE uplink closed",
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
                            "XDRIVE uplink closed",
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
                            "XDRIVE uplink closed",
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
                        "XDRIVE uplink closed",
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

pub(super) fn transport_to_io(err: TransportError) -> io::Error {
    let kind = match err {
        TransportError::Auth(_) => io::ErrorKind::PermissionDenied,
        TransportError::Timeout(_) => io::ErrorKind::TimedOut,
        TransportError::Io(ref e) => e.kind(),
        _ => io::ErrorKind::ConnectionAborted,
    };
    io::Error::new(kind, err.to_string())
}

pub(super) fn format_auth_header(auth_token: Option<&str>) -> Result<String, TransportError> {
    match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "XDRIVE auth token contains control characters".to_string(),
                ));
            }
            Ok(format!("Authorization: Bearer {t}\r\n"))
        }
        None => Ok(String::new()),
    }
}

pub(super) fn unix_secs_to_amz_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

#[derive(Clone)]
pub(super) struct S3SigV4Ctx {
    pub(super) region: String,
    pub(super) access_key_id: String,
    pub(super) secret_key: String,
}

pub(super) struct XdriveHttpReq<'a> {
    pub(super) method: &'a str,
    pub(super) parsed: &'a ParsedHttpRelayUrl,
    pub(super) req_target: &'a str,
    pub(super) sid: &'a str,
    pub(super) target_hdr: &'a str,
    pub(super) auth_hdr: &'a str,
    pub(super) s3_ctx: Option<&'a S3SigV4Ctx>,
    pub(super) body: &'a [u8],
    pub(super) max_resp_bytes: usize,
}

pub(super) async fn xdrive_http_request(
    dial: &XdriveDialContext,
    conn_cache: &mut Option<(String, u16, BoxedAsyncStream)>,
    req: XdriveHttpReq<'_>,
) -> Result<(u16, Vec<u8>), TransportError> {
    let XdriveHttpReq {
        method,
        parsed,
        req_target,
        sid,
        target_hdr,
        auth_hdr,
        s3_ctx,
        body,
        max_resp_bytes,
    } = req;
    let eff_auth_headers = if let Some(s3) = s3_ctx {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let amz_date = unix_secs_to_amz_date(secs);
        let (canonical_uri, canonical_query) = match req_target.split_once('?') {
            Some((u, q)) => (u, q),
            None => (req_target, ""),
        };
        let (payload_hash, date_hdr, auth_val) = sign_s3_sigv4_headers(S3SigV4SignReq {
            method,
            host: &parsed.host_header(),
            canonical_uri,
            canonical_query,
            payload: body,
            region: &s3.region,
            access_key_id: &s3.access_key_id,
            secret_access_key: &s3.secret_key,
            amz_date: &amz_date,
        });
        format!(
            "x-amz-content-sha256: {payload_hash}\r\nx-amz-date: {date_hdr}\r\nAuthorization: {auth_val}\r\n"
        )
    } else {
        auth_hdr.to_string()
    };
    let head_bytes = if body.is_empty() {
        format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nX-Session-Id: {sid}\r\nX-Target: {target_hdr}\r\n{eff_auth_headers}\r\n",
            parsed.host_header()
        )
    } else {
        format!(
            "{method} {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Session-Id: {sid}\r\nX-Target: {target_hdr}\r\n{eff_auth_headers}\r\n",
            parsed.host_header(),
            body.len()
        )
    };

    let mut last_err = TransportError::Protocol(format!("XDRIVE {method} failed"));
    for attempt in 0..2 {
        let needs_dial = attempt > 0
            || conn_cache
                .as_ref()
                .is_none_or(|(h, p, _)| h != &parsed.host || *p != parsed.port);
        if needs_dial {
            let (s, _) = dial.dial(parsed).await?;
            *conn_cache = Some((parsed.host.clone(), parsed.port, s));
        }
        let Some((_, _, stream)) = conn_cache.as_mut() else {
            continue;
        };
        let wr = tokio::time::timeout(dial.timeout, async {
            stream.write_all(head_bytes.as_bytes()).await?;
            if !body.is_empty() {
                stream.write_all(body).await?;
            }
            stream.flush().await
        })
        .await;
        match wr {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                *conn_cache = None;
                last_err = TransportError::Io(e);
                continue;
            }
            Err(_) => {
                *conn_cache = None;
                last_err = TransportError::Timeout(format!("XDRIVE {method} write timed out"));
                continue;
            }
        }
        let resp_head = match read_http_response_head(stream, dial.timeout, "XDRIVE").await {
            Ok(h) => h,
            Err(e) => {
                *conn_cache = None;
                last_err = e;
                continue;
            }
        };
        if resp_head.status == 401 || resp_head.status == 403 {
            *conn_cache = None;
            return Err(TransportError::Auth(format!(
                "XDRIVE {method} rejected credentials (HTTP {})",
                resp_head.status
            )));
        }
        let resp_body = match read_http_body_bounded(
            stream,
            &resp_head,
            max_resp_bytes,
            dial.timeout,
            "XDRIVE",
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                *conn_cache = None;
                return Err(e);
            }
        };
        if resp_head.connection_close
            || (!resp_head.chunked && resp_head.content_length.is_none() && resp_head.status != 204)
        {
            *conn_cache = None;
        }
        return Ok((resp_head.status, resp_body));
    }
    Err(last_err)
}
