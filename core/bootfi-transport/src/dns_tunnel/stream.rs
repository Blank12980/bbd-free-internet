//! Opt-in non-root encrypted DNS tunnel transport (`dnstt` / `XDNS` pattern).
//!
//! Security & clean-DNS invariants:
//! - Strictly separated from BootFI's clean-DNS resolver (v1.0.2 policy unchanged).
//! - Zero raw IP-spoofing (works on standard non-root Android sockets via DoH, DoT, or UDP).
//! - End-to-end authenticated encryption per tunnel session: ephemeral X25519 DH with the pinned
//!   `server_pubkey_hex` -> SHA-256 directional keys -> `ChaCha20-Poly1305` AEAD per frame.
//! - RFC 4648 lowercase unpadded base32 labels strictly capped at `<= 63` bytes and total QNAME
//!   capped at `<= 253` bytes.

use crate::dns::{resolve_dns_doh, resolve_dns_dot, resolve_dns_udp};
use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use bootfi_model::{DnsTunnelConfig, DnsTunnelTransport};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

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

/// Bidirectional encrypted stream over DNS `IN TXT` queries/answers (`AsyncRead + AsyncWrite`).
pub struct DnsTunnelStream {
    pub(super) rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pub(super) read_buf: VecDeque<u8>,
    pub(super) tx: mpsc::Sender<UplinkMsg>,
    pub(super) pending_reserve: Option<ReserveUplinkFut>,
    pub(super) pending_flush: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) pending_close: Option<oneshot::Receiver<io::Result<()>>>,
    pub(super) eof: bool,
    pub(super) worker: JoinHandle<()>,
}

impl Drop for DnsTunnelStream {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl AsyncRead for DnsTunnelStream {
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

impl AsyncWrite for DnsTunnelStream {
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
                        let take = buf.len().min(4096);
                        permit.send(UplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "DNS tunnel closed",
                        )));
                    }
                }
            }
            match self.tx.clone().try_reserve_owned() {
                Ok(p) => {
                    let take = buf.len().min(4096);
                    p.send(UplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "DNS tunnel closed",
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
                            "DNS tunnel closed",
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
                            "DNS tunnel closed",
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
                        "DNS tunnel closed",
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
                            "DNS tunnel closed",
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
                            "DNS tunnel closed",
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
                        "DNS tunnel closed",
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

pub(super) struct SendDnsQueryReq<'a> {
    pub(super) cfg: &'a DnsTunnelConfig,
    pub(super) resolver_sa: SocketAddr,
    pub(super) doh_host: &'a str,
    pub(super) doh_path: &'a str,
    pub(super) query: &'a [u8],
    pub(super) tls: &'a TlsClientProfile,
    pub(super) timeout: Duration,
}

pub(super) async fn send_dns_query(
    req: SendDnsQueryReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<Vec<u8>, TransportError> {
    let SendDnsQueryReq {
        cfg,
        resolver_sa,
        doh_host,
        doh_path,
        query,
        tls,
        timeout,
    } = req;
    match cfg.transport {
        DnsTunnelTransport::Udp => resolve_dns_udp(resolver_sa, query, timeout, protector).await,
        DnsTunnelTransport::Tcp => {
            let mut tcp =
                crate::socket::connect_tcp_protected(resolver_sa, timeout, protector, true).await?;
            crate::dns::resolve_dns_tcp_over_stream(&mut tcp, query, timeout).await
        }
        DnsTunnelTransport::Dot => {
            resolve_dns_dot(resolver_sa, doh_host, query, tls, timeout, protector).await
        }
        DnsTunnelTransport::Doh => {
            resolve_dns_doh(
                resolver_sa,
                doh_host,
                doh_path,
                query,
                tls,
                timeout,
                protector,
            )
            .await
        }
    }
}
