//! AdGuard TrustTunnel client (HTTP/3 & HTTP/2 `CONNECT` + UDP-over-HTTP with `Auto` H3→H2 fallback).

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::socket::SocketProtector;
use base64::Engine as _;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(super) fn format_authority(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::SocketAddr(sa) => match sa.ip() {
            IpAddr::V4(ip) => format!("{ip}:{}", sa.port()),
            IpAddr::V6(ip) => format!("[{ip}]:{}", sa.port()),
        },
        ProxyTarget::Domain { host, port } => format!("{host}:{port}"),
    }
}

pub(super) fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let user = username.map(str::trim).filter(|s| !s.is_empty())?;
    let pass = password.unwrap_or("");
    let tok = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {tok}"))
}

pub(super) async fn resolve_tt_addr(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<SocketAddr, TransportError> {
    crate::wss_relay::resolve_public_host_protected(host, port, allow_ipv6, timeout, protector)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            TransportError::Protocol("TrustTunnel host resolved to no usable address".to_string())
        })
}

pub(super) enum TtUplinkMsg {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<io::Result<()>>),
    Close(tokio::sync::oneshot::Sender<io::Result<()>>),
}

pub(super) type ReserveFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<TtUplinkMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

/// Bidirectional stream tunneled through TrustTunnel HTTP/3 or HTTP/2 `CONNECT`.
pub struct TrustTunnelStream {
    pub(super) rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pub(super) read_buf: VecDeque<u8>,
    pub(super) tx: Option<mpsc::Sender<TtUplinkMsg>>,
    pub(super) pending_reserve: Option<ReserveFut>,
    pub(super) pending_flush: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pub(super) pending_close: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pub(super) eof: bool,
    pub(super) reader: JoinHandle<()>,
    pub(super) writer: JoinHandle<()>,
    pub(super) h3_handle: Option<(quinn::Endpoint, quinn::Connection, JoinHandle<()>)>,
}

impl Drop for TrustTunnelStream {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
        if let Some((_ep, conn, driver_task)) = self.h3_handle.take() {
            conn.close(0u32.into(), b"trusttunnel_drop");
            driver_task.abort();
        }
    }
}

impl AsyncRead for TrustTunnelStream {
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

impl AsyncWrite for TrustTunnelStream {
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
                        permit.send(TtUplinkMsg::Data(buf[..take].to_vec()));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TrustTunnel uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TrustTunnel uplink shut down",
                )));
            };
            match sender.clone().try_reserve_owned() {
                Ok(permit) => {
                    let take = buf.len().min(16_384);
                    permit.send(TtUplinkMsg::Data(buf[..take].to_vec()));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TrustTunnel uplink closed",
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
                            "TrustTunnel uplink closed",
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
                        permit.send(TtUplinkMsg::Flush(dtx));
                        self.pending_flush = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TrustTunnel uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Ok(()));
            };
            let (dtx, drx) = tokio::sync::oneshot::channel();
            match sender.try_send(TtUplinkMsg::Flush(dtx)) {
                Ok(()) => {
                    self.pending_flush = Some(drx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TrustTunnel uplink closed",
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
                            "TrustTunnel uplink closed",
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
                        permit.send(TtUplinkMsg::Close(dtx));
                        self.pending_close = Some(drx);
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        self.pending_reserve = None;
                        self.tx = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TrustTunnel uplink closed",
                        )));
                    }
                }
            }
            let Some(ref sender) = self.tx else {
                return Poll::Ready(Ok(()));
            };
            let (dtx, drx) = tokio::sync::oneshot::channel();
            match sender.try_send(TtUplinkMsg::Close(dtx)) {
                Ok(()) => {
                    self.pending_close = Some(drx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.tx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "TrustTunnel uplink closed",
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
