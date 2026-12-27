use crate::error::TransportError;
use base64::Engine as _;
use rand::RngCore;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::url_frame::*;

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

    pub(super) fn decode_available_frames(&mut self) -> bool {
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

    pub(super) fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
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
            let (head, tail) = self.read_decoded.as_slices();
            let first = max_take.min(head.len());
            buf.put_slice(&head[..first]);
            if first < max_take {
                buf.put_slice(&tail[..max_take - first]);
            }
            self.read_decoded.drain(..max_take);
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
                        let (head, tail) = self.read_decoded.as_slices();
                        let first = max_take.min(head.len());
                        buf.put_slice(&head[..first]);
                        if first < max_take {
                            buf.put_slice(&tail[..max_take - first]);
                        }
                        self.read_decoded.drain(..max_take);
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

pub(super) async fn perform_ws_tunnel_handshake<S>(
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
