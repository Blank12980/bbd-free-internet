//! Native `VLESS` v0 client (`TCP`/`REALITY`, `WS` for EdgeTunnel/CFnew, `XHTTP` H2/H1.1, and UDP).
//!
//! Wire format (VLESS v0):
//! - Request: `0x00 || uuid(16) || addons_len(0x00) || cmd(1=TCP, 2=UDP) || port_be16 || atyp || addr`
//!   where `atyp`: `1 = IPv4(4B)`, `2 = Domain(len+utf8)`, `3 = IPv6(16B)`.
//! - Response header (prepended once on first read): `0x00 || addons_len(1B) || addons`.
//! - UDP payload framing: `len_be16 || datagram_bytes`.

use rand::RngCore;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(super) fn encode_ws_masked_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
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

pub(super) fn encode_ws_masked_binary(payload: &[u8]) -> Vec<u8> {
    encode_ws_masked_frame(0x2, payload)
}

/// Minimal RFC 6455 binary WebSocket wrapper for `VLESS-over-WS` (EdgeTunnel/CFnew compatible).
pub(super) struct SimpleWsStream<S> {
    pub(super) io: S,
    pub(super) read_wire: Vec<u8>,
    pub(super) read_plain: VecDeque<u8>,
    pub(super) write_wire: Vec<u8>,
    pub(super) write_pos: usize,
    pub(super) write_waker: Option<std::task::Waker>,
    pub(super) eof: bool,
}

impl<S> SimpleWsStream<S> {
    pub(super) fn new(io: S, leftover: Vec<u8>) -> Self {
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
    pub(super) fn flush_ws(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

pub(super) enum H2UplinkMsg {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<io::Result<()>>),
    Close(tokio::sync::oneshot::Sender<io::Result<()>>),
}

pub(super) type ReservePermitFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<H2UplinkMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

pub(super) struct H2DuplexStream {
    pub(super) rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pub(super) read_buf: VecDeque<u8>,
    pub(super) tx: Option<mpsc::Sender<H2UplinkMsg>>,
    pub(super) pending_reserve: Option<ReservePermitFut>,
    pub(super) pending_flush: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pub(super) pending_close: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pub(super) eof: bool,
    pub(super) reader: JoinHandle<()>,
    pub(super) writer: JoinHandle<()>,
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
