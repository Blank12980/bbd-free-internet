//! Native `VLESS` v0 client (`TCP`/`REALITY`, `WS` for EdgeTunnel/CFnew, `XHTTP` H2/H1.1, and UDP).
//!
//! Wire format (VLESS v0):
//! - Request: `0x00 || uuid(16) || addons_len(0x00) || cmd(1=TCP, 2=UDP) || port_be16 || atyp || addr`
//!   where `atyp`: `1 = IPv4(4B)`, `2 = Domain(len+utf8)`, `3 = IPv6(16B)`.
//! - Response header (prepended once on first read): `0x00 || addons_len(1B) || addons`.
//! - UDP payload framing: `len_be16 || datagram_bytes`.

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub(super) const VLESS_VERSION: u8 = 0;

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
    pub(super) stream: VlessStream<S>,
    pub(super) incoming: bytes::BytesMut,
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
