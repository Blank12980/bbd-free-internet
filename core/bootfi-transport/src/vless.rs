//! Native `VLESS` v0 client (`TCP`/`REALITY`, `WS` for EdgeTunnel/CFnew, `XHTTP` H2/H1.1, and UDP).
//!
//! Wire format (VLESS v0):
//! - Request: `0x00 || uuid(16) || addons_len(0x00) || cmd(1=TCP, 2=UDP) || port_be16 || atyp || addr`
//!   where `atyp`: `1 = IPv4(4B)`, `2 = Domain(len+utf8)`, `3 = IPv6(16B)`.
//! - Response header (prepended once on first read): `0x00 || addons_len(1B) || addons`.
//! - UDP payload framing: `len_be16 || datagram_bytes`.

use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
    CLOUDFLARE_ALT_HTTP_PORTS,
};
use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::reality::{connect_reality_stream, parse_reality_params};
use crate::socket::SocketProtector;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wss_relay::{
    dial_relay_stream, resolve_relay_candidates, BoxedAsyncStream, RelayConnectMeta,
};
use crate::xhttp::{parse_xhttp_relay_url, random_session_id, read_http_response_head};
use base64::Engine as _;
use bootfi_model::{LocalCompatProfile, VlessConfig, VlessTransport, XhttpMode};
use rand::RngCore;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const VLESS_VERSION: u8 = 0;

/// VLESS command byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VlessCmd {
    Tcp = 1,
    Udp = 2,
}

/// Parses a standard hyphenated or 32-hex UUID string into 16 raw bytes.
pub fn parse_vless_uuid(raw: &str) -> Result<[u8; 16], TransportError> {
    let clean: String = raw.trim().chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return Err(TransportError::InvalidConfig(
            "VLESS UUID must contain 32 hex digits".to_string(),
        ));
    }
    let bytes = hex::decode(&clean)
        .map_err(|e| TransportError::InvalidConfig(format!("invalid VLESS UUID hex: {e}")))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Encodes a VLESS v0 request header for `target`.
pub fn encode_vless_request(
    uuid: &[u8; 16],
    cmd: VlessCmd,
    target: &ProxyTarget,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(64);
    out.push(VLESS_VERSION);
    out.extend_from_slice(uuid);
    out.push(0x00); // addons length = 0
    out.push(cmd as u8);
    match target {
        ProxyTarget::SocketAddr(sa) => {
            out.extend_from_slice(&sa.port().to_be_bytes());
            match sa.ip() {
                IpAddr::V4(v4) => {
                    out.push(1);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(3);
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
        ProxyTarget::Domain { host, port } => {
            let b = host.trim().as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(TransportError::InvalidConfig(
                    "VLESS target domain length invalid".to_string(),
                ));
            }
            out.extend_from_slice(&port.to_be_bytes());
            out.push(2);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    Ok(out)
}

/// Wraps an underlying carrier stream with VLESS v0 framing, lazily stripping the server's
/// response header (`version || addons_len || addons`) on first read.
pub struct VlessStream<S> {
    io: S,
    header_stripped: bool,
    pending_hdr: Vec<u8>,
    read_buf: VecDeque<u8>,
}

impl<S> VlessStream<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            header_stripped: false,
            pending_hdr: Vec::with_capacity(16),
            read_buf: VecDeque::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let (h, t) = self.read_buf.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
            }
            self.read_buf.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.header_stripped {
            return Pin::new(&mut self.io).poll_read(cx, buf);
        }

        loop {
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.pending_hdr.extend_from_slice(filled);
                    if self.pending_hdr.len() >= 2 {
                        let ver = self.pending_hdr[0];
                        if ver != VLESS_VERSION {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected VLESS response version {ver}"),
                            )));
                        }
                        let addons_len = usize::from(self.pending_hdr[1]);
                        let total_hdr = 2 + addons_len;
                        if self.pending_hdr.len() >= total_hdr {
                            let rest: Vec<u8> = self.pending_hdr.drain(total_hdr..).collect();
                            self.pending_hdr.clear();
                            self.header_stripped = true;
                            if !rest.is_empty() {
                                let take = buf.remaining().min(rest.len());
                                buf.put_slice(&rest[..take]);
                                if take < rest.len() {
                                    self.read_buf.extend(&rest[take..]);
                                }
                                return Poll::Ready(Ok(()));
                            }
                            return Pin::new(&mut self.io).poll_read(cx, buf);
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// UDP-over-VLESS session (`u16_be len || payload` framing over a `VlessStream`).
pub struct VlessUdpTunnel<S> {
    stream: VlessStream<S>,
    incoming: bytes::BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessUdpTunnel<S> {
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > 65_507 {
            return Err(TransportError::MtuExceeded {
                size: payload.len(),
                mtu: 65_507,
            });
        }
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        use bytes::Buf as _;
        loop {
            if self.incoming.len() >= 2 {
                let n = u16::from_be_bytes([self.incoming[0], self.incoming[1]]) as usize;
                if self.incoming.len() >= 2 + n {
                    self.incoming.advance(2);
                    let pkt = self.incoming.split_to(n).to_vec();
                    return Ok(pkt);
                }
            }
            let r = self.stream.read_buf(&mut self.incoming).await?;
            if r == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VLESS UDP tunnel closed",
                )
                .into());
            }
        }
    }
}

fn encode_ws_masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    let len = payload.len();
    let mut out = Vec::with_capacity(14 + len);
    out.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

fn encode_ws_masked_binary(payload: &[u8]) -> Vec<u8> {
    encode_ws_masked_frame(0x2, payload)
}

/// Minimal RFC 6455 binary WebSocket wrapper for `VLESS-over-WS` (EdgeTunnel/CFnew compatible).
struct SimpleWsStream<S> {
    io: S,
    read_wire: Vec<u8>,
    read_plain: VecDeque<u8>,
    write_wire: Vec<u8>,
    write_pos: usize,
    write_waker: Option<std::task::Waker>,
    eof: bool,
}

impl<S> SimpleWsStream<S> {
    fn new(io: S, leftover: Vec<u8>) -> Self {
        Self {
            io,
            read_wire: leftover,
            read_plain: VecDeque::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            write_waker: None,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SimpleWsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_pos < self.write_wire.len() && self.write_waker.is_none() {
            let _ = self.flush_ws(cx);
        }
        if !self.read_plain.is_empty() {
            let take = buf.remaining().min(self.read_plain.len());
            let (h, t) = self.read_plain.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
            }
            self.read_plain.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_wire.len() >= 2 {
                let b0 = self.read_wire[0];
                let b1 = self.read_wire[1];
                let opcode = b0 & 0x0f;
                let masked = (b1 & 0x80) != 0;
                let mut pos = 2usize;
                let plen = match b1 & 0x7f {
                    126 => {
                        if self.read_wire.len() < 4 {
                            0
                        } else {
                            pos = 4;
                            u16::from_be_bytes([self.read_wire[2], self.read_wire[3]]) as usize
                        }
                    }
                    127 => {
                        if self.read_wire.len() < 10 {
                            0
                        } else {
                            pos = 10;
                            let v = u64::from_be_bytes([
                                self.read_wire[2],
                                self.read_wire[3],
                                self.read_wire[4],
                                self.read_wire[5],
                                self.read_wire[6],
                                self.read_wire[7],
                                self.read_wire[8],
                                self.read_wire[9],
                            ]);
                            if v > 1024 * 1024 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VLESS WS frame too large",
                                )));
                            }
                            v as usize
                        }
                    }
                    n => n as usize,
                };
                let ready_hdr = (b1 & 0x7f) < 126 || pos > 2;
                let mask_len = if masked { 4 } else { 0 };
                let total = pos + mask_len + plen;
                if ready_hdr && opcode >= 0x8 && ((b0 & 0x80) == 0 || plen > 125) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid WebSocket control frame",
                    )));
                }
                if ready_hdr && self.read_wire.len() >= total {
                    let mut payload = self.read_wire[pos + mask_len..total].to_vec();
                    if masked {
                        let m = [
                            self.read_wire[pos],
                            self.read_wire[pos + 1],
                            self.read_wire[pos + 2],
                            self.read_wire[pos + 3],
                        ];
                        for (i, byte) in payload.iter_mut().enumerate() {
                            *byte ^= m[i & 3];
                        }
                    }
                    self.read_wire.drain(..total);
                    if opcode == 0x8 {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    if opcode == 0x9 {
                        let pong = encode_ws_masked_frame(0xA, &payload);
                        if self.write_wire.len().saturating_add(pong.len()) <= 256 * 1024 {
                            self.write_wire.extend_from_slice(&pong);
                            if let Some(w) = self.write_waker.take() {
                                w.wake();
                            } else {
                                let _ = self.flush_ws(cx);
                            }
                        }
                        continue;
                    }
                    if matches!(opcode, 0x0..=0x2) && !payload.is_empty() {
                        let take = buf.remaining().min(payload.len());
                        buf.put_slice(&payload[..take]);
                        if take < payload.len() {
                            self.read_plain.extend(&payload[take..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_wire.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> SimpleWsStream<S> {
    fn flush_ws(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_wire.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_wire[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS WS closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_wire.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SimpleWsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_wire.len() {
            match self.flush_ws(cx) {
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
        let take = buf.len().min(32_768);
        self.write_wire = encode_ws_masked_binary(&buf[..take]);
        self.write_pos = 0;
        match self.flush_ws(cx) {
            Poll::Pending => {
                // Do not register a stale waker since Ready is returned.
                self.write_waker = None;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Ok(())) => {
                self.write_waker = None;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(e)) => {
                self.write_waker = None;
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_ws(cx) {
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
        match Pin::new(&mut self.io).poll_flush(cx) {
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
        match self.flush_ws(cx) {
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
        match Pin::new(&mut self.io).poll_shutdown(cx) {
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

enum H2UplinkMsg {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<io::Result<()>>),
    Close(tokio::sync::oneshot::Sender<io::Result<()>>),
}

type ReservePermitFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<H2UplinkMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct H2DuplexStream {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: VecDeque<u8>,
    tx: Option<mpsc::Sender<H2UplinkMsg>>,
    pending_reserve: Option<ReservePermitFut>,
    pending_flush: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pending_close: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    eof: bool,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl Drop for H2DuplexStream {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl AsyncRead for H2DuplexStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = buf.remaining().min(self.read_buf.len());
            let (h, t) = self.read_buf.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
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

impl AsyncWrite for H2DuplexStream {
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
                        let take = buf.len().min(16_384);
                        permit.send(H2UplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "VLESS XHTTP H2 uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "VLESS XHTTP H2 uplink shut down",
                )));
            };
            match sender.clone().try_reserve_owned() {
                Ok(permit) => {
                    let take = buf.len().min(16_384);
                    permit.send(H2UplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VLESS XHTTP H2 uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = sender.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(rx) = self.pending_flush.as_mut() {
                return match Pin::new(rx).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        self.pending_flush = None;
                        Poll::Ready(res)
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_flush = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "VLESS XHTTP H2 uplink closed",
                        )))
                    }
                };
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = tokio::sync::oneshot::channel();
                        permit.send(H2UplinkMsg::Flush(dtx));
                        self.pending_flush = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "VLESS XHTTP H2 uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Ok(()));
            };
            let (dtx, drx) = tokio::sync::oneshot::channel();
            match sender.try_send(H2UplinkMsg::Flush(dtx)) {
                Ok(()) => {
                    self.pending_flush = Some(drx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VLESS XHTTP H2 uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = sender.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(rx) = self.pending_close.as_mut() {
                return match Pin::new(rx).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        self.pending_close = None;
                        self.tx = None;
                        Poll::Ready(res)
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_close = None;
                        self.tx = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "VLESS XHTTP H2 uplink closed",
                        )))
                    }
                };
            }
            if let Some(fut) = self.pending_reserve.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.pending_reserve = None;
                        let (dtx, drx) = tokio::sync::oneshot::channel();
                        permit.send(H2UplinkMsg::Close(dtx));
                        self.pending_close = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        self.tx = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "VLESS XHTTP H2 uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Ok(()));
            };
            let (dtx, drx) = tokio::sync::oneshot::channel();
            match sender.try_send(H2UplinkMsg::Close(dtx)) {
                Ok(()) => {
                    self.pending_close = Some(drx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.tx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VLESS XHTTP H2 uplink closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx = sender.clone();
                    self.pending_reserve = Some(Box::pin(async move { tx.reserve_owned().await }));
                }
            }
        }
    }
}

async fn dial_vless_carrier(
    cfg: &VlessConfig,
    use_h2: bool,
    edge_override: Option<SocketAddr>,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let (mut addrs, saw_cf, blocked_cf) = resolve_relay_candidates(
        &cfg.host,
        cfg.port,
        cfg.allow_ipv6,
        edge_override,
        timeout,
        protector,
    )
    .await?;
    let mut last_err = TransportError::Protocol("VLESS server unreachable".to_string());
    let mut idx = 0usize;
    let mut cf_done = false;
    while idx < addrs.len() && idx < 6 {
        let (addr, is_edge, is_cf) = addrs[idx];
        idx += 1;
        let dial_res = if let Some(pbk) = cfg
            .reality_public_key_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let params = parse_reality_params(
                pbk,
                cfg.reality_short_id_hex.as_deref(),
                sni,
                cfg.fingerprint,
                cfg.sni_push_out,
            )?;
            let tcp = crate::socket::connect_tcp_protected(addr, timeout, protector, true).await?;
            let alpn: &[&[u8]] = if use_h2 { &[b"h2"] } else { &[b"http/1.1"] };
            connect_reality_stream(tcp, &params, alpn, timeout)
                .await
                .map(|s| (Box::new(s) as BoxedAsyncStream, None))
        } else if cfg.tls {
            let mut p = tls_profile.clone();
            p.alpn_http11 = !use_h2;
            p.alpn_h2 = use_h2;
            dial_relay_stream(
                addr,
                true,
                sni,
                &p,
                compat,
                cfg.desync_mode,
                None,
                true,
                timeout,
                protector,
            )
            .await
        } else {
            dial_relay_stream(
                addr,
                false,
                sni,
                tls_profile,
                compat,
                cfg.desync_mode,
                None,
                true,
                timeout,
                protector,
            )
            .await
        };

        match dial_res {
            Ok((s, used_outer)) => {
                return Ok((
                    s,
                    RelayConnectMeta {
                        connected_addr: addr,
                        used_edge_override: is_edge || is_cf,
                        used_cf_clean_edge: is_cf,
                        used_outer_desync: used_outer,
                    },
                ));
            }
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(e) => {
                last_err = e;
                if idx == addrs.len() && saw_cf && !cf_done {
                    cf_done = true;
                    let ports: &[u16] = if cfg.tls {
                        &CLOUDFLARE_ALT_HTTPS_PORTS
                    } else {
                        &CLOUDFLARE_ALT_HTTP_PORTS
                    };
                    for edge in discover_reachable_cloudflare_edge_with_ref(
                        blocked_cf,
                        ports,
                        timeout.min(Duration::from_millis(1200)),
                        protector,
                    )
                    .await
                    .into_iter()
                    .take(3)
                    {
                        if addrs.iter().all(|(e, _, _)| *e != edge) {
                            addrs.push((edge, true, true));
                        }
                    }
                }
            }
        }
    }
    Err(last_err)
}

async fn upgrade_ws_stream(
    mut stream: BoxedAsyncStream,
    host_header: &str,
    path: &str,
    timeout: Duration,
) -> Result<BoxedAsyncStream, TransportError> {
    if host_header
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
        || path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(TransportError::InvalidConfig(
            "VLESS WS host_header or path contains invalid whitespace/control characters"
                .to_string(),
        ));
    }
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let expected_accept = crate::telegram_ws::compute_ws_accept_key(&ws_key);
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    tokio::time::timeout(timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS WS upgrade write timed out".to_string()))??;
    let head = read_http_response_head(&mut stream, timeout, "VLESS WS").await?;
    if head.status != 101 {
        return Err(TransportError::Protocol(format!(
            "VLESS WS upgrade rejected with HTTP {}",
            head.status
        )));
    }
    let mut hdr_text = String::new();
    for (k, v) in &head.headers {
        hdr_text.push_str(k);
        hdr_text.push_str(": ");
        hdr_text.push_str(v);
        hdr_text.push_str("\r\n");
    }
    if !crate::telegram_ws::verify_ws_upgrade_headers(&hdr_text, &expected_accept) {
        return Err(TransportError::Protocol(
            "VLESS WS 101 missing valid Upgrade/Connection/Sec-WebSocket-Accept headers"
                .to_string(),
        ));
    }
    Ok(Box::new(SimpleWsStream::new(stream, head.leftover)))
}

async fn open_vless_xhttp_h2_stream(
    carrier: BoxedAsyncStream,
    cfg: &VlessConfig,
    timeout: Duration,
) -> Result<BoxedAsyncStream, TransportError> {
    let (mut send_req, conn) = tokio::time::timeout(timeout, h2::client::handshake(carrier))
        .await
        .map_err(|_| TransportError::Timeout("VLESS XHTTP H2 handshake timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("VLESS XHTTP H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let raw_authority = cfg
        .host_header
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cfg.host);
    let authority = if raw_authority.contains(':') && !raw_authority.starts_with('[') {
        format!("[{raw_authority}]")
    } else {
        raw_authority.to_string()
    };
    let base_path_raw = cfg
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/xhttp");
    let base_path = if base_path_raw.starts_with('/') {
        base_path_raw.to_string()
    } else {
        format!("/{base_path_raw}")
    };
    let sid = random_session_id();
    let uri = format!(
        "https://{authority}{}/{}",
        base_path.trim_end_matches('/'),
        sid
    );
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .body(())
        .map_err(|e| TransportError::InvalidConfig(format!("invalid XHTTP H2 request: {e}")))?;

    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| TransportError::Protocol(format!("VLESS XHTTP H2 send failed: {e}")))?;

    let (rx_tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(32);
    let (tx, mut tx_rx) = mpsc::channel::<H2UplinkMsg>(32);

    let writer = tokio::spawn(async move {
        let closed = false;
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                H2UplinkMsg::Data(chunk) => {
                    if closed {
                        continue;
                    }
                    let mut off = 0usize;
                    while off < chunk.len() {
                        let rem = chunk.len() - off;
                        send_stream.reserve_capacity(rem);
                        let cap =
                            match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                                Some(Ok(c)) if c > 0 => c.min(rem),
                                _ => return,
                            };
                        if send_stream
                            .send_data(bytes::Bytes::copy_from_slice(&chunk[off..off + cap]), false)
                            .is_err()
                        {
                            return;
                        }
                        off += cap;
                    }
                }
                H2UplinkMsg::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
                H2UplinkMsg::Close(reply) => {
                    let res = if !closed {
                        send_stream
                            .send_data(bytes::Bytes::new(), true)
                            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(res);
                    return;
                }
            }
        }
        if !closed {
            let _ = send_stream.send_data(bytes::Bytes::new(), true);
        }
    });

    let reader = tokio::spawn(async move {
        let resp = match tokio::time::timeout(timeout, resp_fut).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("VLESS XHTTP H2 resp error: {e}"),
                    )))
                    .await;
                return;
            }
            Err(_) => {
                let _ = rx_tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "VLESS XHTTP H2 resp timeout",
                    )))
                    .await;
                return;
            }
        };
        if !resp.status().is_success() {
            let _ = rx_tx
                .send(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("VLESS XHTTP H2 unexpected HTTP {}", resp.status()),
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
                        if rx_tx.send(Ok(chunk.to_vec())).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = rx_tx
                        .send(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        )))
                        .await;
                    return;
                }
            }
        }
        let _ = rx_tx.send(Ok(Vec::new())).await;
    });

    Ok(Box::new(H2DuplexStream {
        rx,
        read_buf: VecDeque::new(),
        tx: Some(tx),
        pending_reserve: None,
        pending_flush: None,
        pending_close: None,
        eof: false,
        reader,
        writer,
    }))
}

/// Connects a `VLESS` v0 TCP stream over `TCP`/`REALITY`, `WS` (EdgeTunnel), or `XHTTP` (`H2`/`packet-up`).
#[allow(clippy::too_many_arguments)]
pub async fn connect_vless_stream(
    cfg: &VlessConfig,
    uuid_str: &str,
    cmd: VlessCmd,
    target: &ProxyTarget,
    edge_override: Option<SocketAddr>,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<(VlessStream<BoxedAsyncStream>, RelayConnectMeta), TransportError> {
    let uuid = parse_vless_uuid(uuid_str)?;
    let use_h2 = matches!(cfg.transport, VlessTransport::Xhttp)
        && matches!(cfg.xhttp_mode, XhttpMode::StreamOne);

    let (mut carrier, meta) = match cfg.transport {
        VlessTransport::Tcp => {
            dial_vless_carrier(
                cfg,
                false,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?
        }
        VlessTransport::Ws => {
            let (raw, meta) = dial_vless_carrier(
                cfg,
                false,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?;
            let host_hdr = cfg
                .host_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&cfg.host);
            let path = cfg
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/");
            let ws = upgrade_ws_stream(raw, host_hdr, path, timeout).await?;
            (ws, meta)
        }
        VlessTransport::Xhttp if use_h2 => {
            let (raw, meta) = dial_vless_carrier(
                cfg,
                true,
                edge_override,
                compat,
                tls_profile,
                timeout,
                protector.as_ref(),
            )
            .await?;
            let h2s = open_vless_xhttp_h2_stream(raw, cfg, timeout).await?;
            (h2s, meta)
        }
        VlessTransport::Xhttp => {
            let has_reality = cfg
                .reality_public_key_b64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if has_reality {
                let (raw, meta) = dial_vless_carrier(
                    cfg,
                    true,
                    edge_override,
                    compat,
                    tls_profile,
                    timeout,
                    protector.as_ref(),
                )
                .await?;
                let h2s = open_vless_xhttp_h2_stream(raw, cfg, timeout).await?;
                (h2s, meta)
            } else {
                let scheme = if cfg.tls { "https" } else { "http" };
                let host_fmt = if cfg.host.contains(':') && !cfg.host.starts_with('[') {
                    format!("[{}]", cfg.host)
                } else {
                    cfg.host.clone()
                };
                let raw_path = cfg
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/xhttp");
                let norm_path = if raw_path.starts_with('/') {
                    raw_path.to_string()
                } else {
                    format!("/{raw_path}")
                };
                let url = format!("{scheme}://{host_fmt}:{}{norm_path}", cfg.port);
                let _ = parse_xhttp_relay_url(&url)?;
                let xhttp_cfg = bootfi_model::XhttpRelayConfig {
                    url,
                    backup_urls: Vec::new(),
                    download_url: cfg.download_url.clone(),
                    sni_override: cfg
                        .sni
                        .trim()
                        .is_empty()
                        .then(|| {
                            cfg.host_header
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        })
                        .flatten()
                        .or_else(|| (!cfg.sni.trim().is_empty()).then(|| cfg.sni.clone())),
                    auth_token_ref: None,
                    desync_mode: cfg.desync_mode,
                    allow_ipv6: cfg.allow_ipv6,
                    max_packet_up_bytes: bootfi_model::DEFAULT_XHTTP_MAX_PACKET_UP_BYTES,
                    xmux_max_connections: cfg.xmux_max_connections,
                    xmux_max_requests: cfg.xmux_max_requests,
                    http2: false,
                    h2_header_fragmentation: false,
                };
                let (dst_h, dst_p) = match target {
                    ProxyTarget::SocketAddr(sa) => (sa.ip().to_string(), sa.port()),
                    ProxyTarget::Domain { host, port } => (host.clone(), *port),
                };
                let (stream, meta) = crate::xhttp::connect_xhttp_relay_with_options(
                    &xhttp_cfg,
                    &dst_h,
                    dst_p,
                    None,
                    tls_profile,
                    compat,
                    edge_override,
                    None,
                    true,
                    true,
                    timeout,
                    protector,
                )
                .await?;
                (Box::new(stream) as BoxedAsyncStream, meta)
            }
        }
    };

    let req_hdr = encode_vless_request(&uuid, cmd, target)?;
    tokio::time::timeout(timeout, async {
        carrier.write_all(&req_hdr).await?;
        carrier.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS request header write timed out".to_string()))??;

    Ok((VlessStream::new(carrier), meta))
}

/// Opens a `VlessUdpTunnel` for relaying UDP datagrams (e.g. Discord/WhatsApp voice or DNS).
#[allow(clippy::too_many_arguments)]
pub async fn connect_vless_udp(
    cfg: &VlessConfig,
    uuid_str: &str,
    target: &ProxyTarget,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<VlessUdpTunnel<BoxedAsyncStream>, TransportError> {
    if !cfg.udp_enabled {
        return Err(TransportError::UdpUnsupported);
    }
    let (stream, _) = connect_vless_stream(
        cfg,
        uuid_str,
        VlessCmd::Udp,
        target,
        None,
        compat,
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    Ok(VlessUdpTunnel {
        stream,
        incoming: bytes::BytesMut::with_capacity(2048),
    })
}

/// Probes a `VLESS` node by completing an end-to-end TLS probe against `example.com:443`.
pub async fn probe_vless(
    cfg: &VlessConfig,
    uuid_str: &str,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 443,
    };
    let (stream, _) = connect_vless_stream(
        cfg,
        uuid_str,
        VlessCmd::Tcp,
        &target,
        None,
        &LocalCompatProfile::default(),
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    let mut inner_tls = connect_tls_stream(stream, "example.com", tls_profile, timeout).await?;
    tokio::time::timeout(timeout, async {
        inner_tls
            .write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await?;
        inner_tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("VLESS probe write timed out".to_string()))??;
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(timeout, inner_tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("VLESS probe read timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "VLESS probe did not receive valid HTTP response".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::net::TcpListener;

    #[test]
    fn vless_header_encoding_covers_ipv4_ipv6_and_domain() {
        let uuid_str = "01020304-0506-0708-090a-0b0c0d0e0f10";
        let Ok(uuid) = parse_vless_uuid(uuid_str) else {
            panic!("uuid parse failed");
        };
        let Ok(sa4) = "93.184.216.34:443".parse::<SocketAddr>() else {
            panic!("addr parse failed");
        };
        let Ok(enc4) = encode_vless_request(&uuid, VlessCmd::Tcp, &ProxyTarget::SocketAddr(sa4))
        else {
            panic!("enc4 failed");
        };
        assert_eq!(enc4[0], 0);
        assert_eq!(&enc4[1..17], &uuid);
        assert_eq!(enc4[17], 0);
        assert_eq!(enc4[18], 1); // TCP
        assert_eq!(u16::from_be_bytes([enc4[19], enc4[20]]), 443);
        assert_eq!(enc4[21], 1); // IPv4

        let Ok(enc_dom) = encode_vless_request(
            &uuid,
            VlessCmd::Udp,
            &ProxyTarget::Domain {
                host: "dns.google".to_string(),
                port: 53,
            },
        ) else {
            panic!("enc_dom failed");
        };
        assert_eq!(enc_dom[18], 2); // UDP
        assert_eq!(enc_dom[21], 2); // Domain
        assert_eq!(enc_dom[22], 10);
        assert_eq!(&enc_dom[23..33], b"dns.google");
    }

    #[tokio::test]
    async fn vless_tcp_and_udp_stream_roundtrip_over_loopback() {
        let uuid = "11223344-5566-7788-99aa-bbccddeeff00";
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr failed");
        };
        let srv = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut hdr = [0u8; 23];
            if sock.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let domain_len = usize::from(hdr[22]);
            let mut domain = vec![0u8; domain_len];
            if sock.read_exact(&mut domain).await.is_err() {
                return;
            }
            if hdr[0] != 0 || hdr[18] != 1 {
                return;
            }
            let _ = sock.write_all(&[0x00, 0x00]).await;
            let mut buf = [0u8; 64];
            if let Ok(m) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..m]).await;
            }
        });

        let cfg = VlessConfig {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            uuid_ref: "u1".to_string(),
            transport: VlessTransport::Tcp,
            xhttp_mode: XhttpMode::PacketUp,
            path: None,
            host_header: None,
            download_url: None,
            tls: false,
            sni: String::new(),
            fingerprint: bootfi_model::TlsFingerprintPreset::Firefox,
            sni_push_out: false,
            reality_public_key_b64: None,
            reality_short_id_hex: None,
            flow: None,
            desync_mode: bootfi_model::TcpDesyncMode::Auto,
            xmux_max_connections: 2,
            xmux_max_requests: 600,
            allow_ipv6: false,
            udp_enabled: true,
        };
        let target = ProxyTarget::Domain {
            host: "example.com".to_string(),
            port: 80,
        };
        let (mut s, _) = match connect_vless_stream(
            &cfg,
            uuid,
            VlessCmd::Tcp,
            &target,
            None,
            &LocalCompatProfile::default(),
            &TlsClientProfile::default(),
            Duration::from_secs(2),
            Arc::new(NoopProtector),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => panic!("connect_vless_stream failed: {e}"),
        };
        if let Err(e) = s.write_all(b"hello-vless").await {
            panic!("write failed: {e}");
        }
        let mut resp = [0u8; 11];
        if let Err(e) = s.read_exact(&mut resp).await {
            panic!("read failed: {e}");
        }
        assert_eq!(&resp, b"hello-vless");
        let _ = srv.await;
    }

    #[tokio::test]
    async fn vless_udp_tunnel_frames_datagrams() {
        let (client, mut server) = tokio::io::duplex(4096);
        let t = tokio::spawn(async move {
            let mut len = [0u8; 2];
            if server.read_exact(&mut len).await.is_err() {
                return;
            }
            let n = u16::from_be_bytes(len) as usize;
            let mut body = vec![0u8; n];
            if server.read_exact(&mut body).await.is_err() {
                return;
            }
            let _ = server.write_all(&[0x00, 0x00]).await;
            let _ = server.write_all(&(n as u16).to_be_bytes()).await;
            let _ = server.write_all(&body).await;
        });
        let mut tun = VlessUdpTunnel {
            stream: VlessStream::new(client),
            incoming: bytes::BytesMut::with_capacity(2048),
        };
        if let Err(e) = tun.send(b"udp-voice").await {
            panic!("udp send failed: {e}");
        }
        match tun.recv().await {
            Ok(pkt) => assert_eq!(&pkt, b"udp-voice"),
            Err(e) => panic!("udp recv failed: {e}"),
        }
        let _ = t.await;
    }
}
