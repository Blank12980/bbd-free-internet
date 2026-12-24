//! AdGuard TrustTunnel client (HTTP/3 & HTTP/2 `CONNECT` + UDP-over-HTTP with `Auto` H3→H2 fallback).

use crate::error::TransportError;
use crate::hysteria2::build_quic_client_config;
use crate::proxy::ProxyTarget;
use crate::socket::{connect_tcp_protected, create_protected_quinn_endpoint, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use base64::Engine as _;
use bootfi_model::{TrustTunnelConfig, TrustTunnelProtocol};
use bytes::{Buf, Bytes, BytesMut};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

fn format_authority(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::SocketAddr(sa) => match sa.ip() {
            IpAddr::V4(ip) => format!("{ip}:{}", sa.port()),
            IpAddr::V6(ip) => format!("[{ip}]:{}", sa.port()),
        },
        ProxyTarget::Domain { host, port } => format!("{host}:{port}"),
    }
}

fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let user = username.map(str::trim).filter(|s| !s.is_empty())?;
    let pass = password.unwrap_or("");
    let tok = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    Some(format!("Basic {tok}"))
}

async fn resolve_tt_addr(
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

enum TtUplinkMsg {
    Data(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<io::Result<()>>),
    Close(tokio::sync::oneshot::Sender<io::Result<()>>),
}

type ReserveFut = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<TtUplinkMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

/// Bidirectional stream tunneled through TrustTunnel HTTP/3 or HTTP/2 `CONNECT`.
pub struct TrustTunnelStream {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: VecDeque<u8>,
    tx: Option<mpsc::Sender<TtUplinkMsg>>,
    pending_reserve: Option<ReserveFut>,
    pending_flush: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    pending_close: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    eof: bool,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl Drop for TrustTunnelStream {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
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

async fn connect_tt_h2(
    addr: SocketAddr,
    sni: &str,
    target_auth: &str,
    auth_hdr: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TrustTunnelStream, TransportError> {
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    let mut h2_tls = tls_profile.clone();
    h2_tls.alpn_http11 = false;
    h2_tls.alpn_h2 = true;
    let tls = connect_tls_stream(tcp, sni, &h2_tls, timeout).await?;
    let (mut send_req, conn) = tokio::time::timeout(timeout, h2::client::handshake(tls))
        .await
        .map_err(|_| TransportError::Timeout("TrustTunnel H2 handshake timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("TrustTunnel H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut req_b = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(target_auth);
    if let Some(a) = auth_hdr {
        req_b = req_b.header("proxy-authorization", a);
    }
    let req = req_b
        .body(())
        .map_err(|e| TransportError::InvalidConfig(format!("TrustTunnel H2 request: {e}")))?;
    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| TransportError::Protocol(format!("TrustTunnel H2 send failed: {e}")))?;
    let resp = tokio::time::timeout(timeout, resp_fut)
        .await
        .map_err(|_| TransportError::Timeout("TrustTunnel H2 CONNECT timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("TrustTunnel H2 CONNECT failed: {e}")))?;
    if resp.status().as_u16() == 401 || resp.status().as_u16() == 407 {
        return Err(TransportError::Auth(format!(
            "TrustTunnel H2 auth rejected ({})",
            resp.status()
        )));
    }
    if !resp.status().is_success() {
        return Err(TransportError::Protocol(format!(
            "TrustTunnel H2 CONNECT HTTP {}",
            resp.status()
        )));
    }

    let (rx_tx, rx) = mpsc::channel(32);
    let (tx, mut tx_rx) = mpsc::channel::<TtUplinkMsg>(32);
    let writer = tokio::spawn(async move {
        let closed = false;
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                TtUplinkMsg::Data(chunk) => {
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
                            .send_data(Bytes::copy_from_slice(&chunk[off..off + cap]), false)
                            .is_err()
                        {
                            return;
                        }
                        off += cap;
                    }
                }
                TtUplinkMsg::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
                TtUplinkMsg::Close(reply) => {
                    let res = if !closed {
                        send_stream
                            .send_data(Bytes::new(), true)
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
            let _ = send_stream.send_data(Bytes::new(), true);
        }
    });
    let reader = tokio::spawn(async move {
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
    Ok(TrustTunnelStream {
        rx,
        read_buf: VecDeque::new(),
        tx: Some(tx),
        pending_reserve: None,
        pending_flush: None,
        pending_close: None,
        eof: false,
        reader,
        writer,
    })
}

async fn connect_tt_h3(
    addr: SocketAddr,
    sni: &str,
    target_auth: &str,
    auth_hdr: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TrustTunnelStream, TransportError> {
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0"
            .parse()
            .map_err(|_| TransportError::InvalidConfig("invalid bind".to_string()))?
    } else {
        "[::]:0"
            .parse()
            .map_err(|_| TransportError::InvalidConfig("invalid bind".to_string()))?
    };
    let client_cfg = build_quic_client_config(&[b"h3"], None, false, tls_profile)?;
    let ep = create_protected_quinn_endpoint(bind_addr, client_cfg, protector)?;
    let conn = tokio::time::timeout(
        timeout,
        ep.connect(addr, sni)
            .map_err(|e| TransportError::InvalidConfig(format!("TrustTunnel H3 connect: {e}")))?,
    )
    .await
    .map_err(|_| TransportError::Timeout("TrustTunnel H3 handshake timed out".to_string()))?
    .map_err(crate::hysteria2::classify_quinn_connect_error)?;

    let (mut driver, mut send_req) = tokio::time::timeout(
        timeout,
        h3::client::new(h3_quinn::Connection::new(conn.clone())),
    )
    .await
    .map_err(|_| TransportError::Timeout("TrustTunnel H3 init timed out".to_string()))?
    .map_err(|e| TransportError::Protocol(format!("TrustTunnel H3 init failed: {e}")))?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut req_b = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(target_auth);
    if let Some(a) = auth_hdr {
        req_b = req_b.header("proxy-authorization", a);
    }
    let req = req_b
        .body(())
        .map_err(|e| TransportError::InvalidConfig(format!("TrustTunnel H3 req: {e}")))?;
    let mut stream = tokio::time::timeout(timeout, send_req.send_request(req))
        .await
        .map_err(|_| TransportError::Timeout("TrustTunnel H3 send timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("TrustTunnel H3 send failed: {e}")))?;
    let resp = tokio::time::timeout(timeout, stream.recv_response())
        .await
        .map_err(|_| TransportError::Timeout("TrustTunnel H3 resp timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("TrustTunnel H3 resp failed: {e}")))?;
    if resp.status().as_u16() == 401 || resp.status().as_u16() == 407 {
        return Err(TransportError::Auth(format!(
            "TrustTunnel H3 auth rejected ({})",
            resp.status()
        )));
    }
    if !resp.status().is_success() {
        return Err(TransportError::Protocol(format!(
            "TrustTunnel H3 CONNECT HTTP {}",
            resp.status()
        )));
    }

    let (mut send_s, mut recv_s) = stream.split();
    let (rx_tx, rx) = mpsc::channel(32);
    let (tx, mut tx_rx) = mpsc::channel::<TtUplinkMsg>(32);
    let writer = tokio::spawn(async move {
        let closed = false;
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                TtUplinkMsg::Data(chunk) => {
                    if closed {
                        continue;
                    }
                    if send_s.send_data(Bytes::from(chunk)).await.is_err() {
                        return;
                    }
                }
                TtUplinkMsg::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
                TtUplinkMsg::Close(reply) => {
                    let res = if !closed {
                        send_s
                            .finish()
                            .await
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
            let _ = send_s.finish().await;
        }
    });
    let reader = tokio::spawn(async move {
        let _keep = (ep, conn, send_req);
        loop {
            match recv_s.recv_data().await {
                Ok(Some(mut buf)) => {
                    let mut out = BytesMut::with_capacity(buf.remaining());
                    while buf.has_remaining() {
                        let chunk = buf.chunk();
                        out.extend_from_slice(chunk);
                        let n = chunk.len();
                        buf.advance(n);
                    }
                    if !out.is_empty() && rx_tx.send(Ok(out.to_vec())).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    let _ = rx_tx.send(Ok(Vec::new())).await;
                    return;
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
    });
    Ok(TrustTunnelStream {
        rx,
        read_buf: VecDeque::new(),
        tx: Some(tx),
        pending_reserve: None,
        pending_flush: None,
        pending_close: None,
        eof: false,
        reader,
        writer,
    })
}

/// Connects a TCP stream through TrustTunnel with `Auto` H3→H2 fallback.
pub async fn connect_trusttunnel(
    cfg: &TrustTunnelConfig,
    password: Option<&str>,
    target: &ProxyTarget,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TrustTunnelStream, TransportError> {
    let addr = resolve_tt_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let target_auth = format_authority(target);
    let auth_hdr = basic_auth_header(cfg.username.as_deref(), password);
    match cfg.protocol {
        TrustTunnelProtocol::Http2 => {
            connect_tt_h2(
                addr,
                sni,
                &target_auth,
                auth_hdr.as_deref(),
                tls_profile,
                timeout,
                protector,
            )
            .await
        }
        TrustTunnelProtocol::Http3 => {
            connect_tt_h3(
                addr,
                sni,
                &target_auth,
                auth_hdr.as_deref(),
                tls_profile,
                timeout,
                protector,
            )
            .await
        }
        TrustTunnelProtocol::Auto => {
            match connect_tt_h3(
                addr,
                sni,
                &target_auth,
                auth_hdr.as_deref(),
                tls_profile,
                timeout.min(Duration::from_millis(2200)),
                protector,
            )
            .await
            {
                Ok(s) => Ok(s),
                Err(e @ (TransportError::Auth(_) | TransportError::TlsCert(_))) => Err(e),
                Err(_) => {
                    connect_tt_h2(
                        addr,
                        sni,
                        &target_auth,
                        auth_hdr.as_deref(),
                        tls_profile,
                        timeout,
                        protector,
                    )
                    .await
                }
            }
        }
    }
}

/// Opens a UDP-over-HTTP/3 (`CONNECT-UDP` RFC 9298) tunnel via a TrustTunnel node.
pub async fn connect_trusttunnel_udp(
    cfg: &TrustTunnelConfig,
    password: Option<&str>,
    target: SocketAddr,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<crate::masque::H3UdpTunnel, TransportError> {
    if !cfg.udp_enabled {
        return Err(TransportError::UdpUnsupported);
    }
    let addr = resolve_tt_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let auth = cfg
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| (u, password.unwrap_or("")));
    crate::masque::connect_udp_h3(addr, sni, target, auth, tls_profile, timeout, protector).await
}

/// Probes a TrustTunnel node via `CONNECT example.com:443`.
pub async fn probe_trusttunnel(
    cfg: &TrustTunnelConfig,
    password: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 443,
    };
    let _ = connect_trusttunnel(cfg, password, &target, tls_profile, timeout, protector).await?;
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn trusttunnel_basic_auth_and_authority_formatting() {
        assert_eq!(
            basic_auth_header(Some("alice"), Some("secret")).as_deref(),
            Some("Basic YWxpY2U6c2VjcmV0")
        );
        assert_eq!(basic_auth_header(None, Some("secret")), None);
        let Ok(v6) = "[2001:db8::1]:443".parse::<SocketAddr>() else {
            panic!("v6 parse");
        };
        assert_eq!(
            format_authority(&ProxyTarget::SocketAddr(v6)),
            "[2001:db8::1]:443"
        );
    }

    #[tokio::test]
    async fn trusttunnel_h2_connect_echoes_over_loopback() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr");
        };
        let srv = tokio::spawn(async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut conn) = h2::server::handshake(sock).await else {
                return;
            };
            while let Some(res) = conn.accept().await {
                let Ok((req, mut respond)) = res else {
                    break;
                };
                tokio::spawn(async move {
                    if req.method() != http::Method::CONNECT {
                        return;
                    }
                    let Ok(resp) = http::Response::builder().status(200).body(()) else {
                        return;
                    };
                    let Ok(mut send) = respond.send_response(resp, false) else {
                        return;
                    };
                    let mut body = req.into_body();
                    while let Some(Ok(chunk)) = body.data().await {
                        let len = chunk.len();
                        let _ = body.flow_control().release_capacity(len);
                        let _ = send.send_data(chunk, false);
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
            }
        });

        let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
            panic!("connect");
        };
        let Ok((mut send_req, conn)) = h2::client::handshake(tcp).await else {
            panic!("h2 hs");
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let Ok(req) = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .body(())
        else {
            panic!("req");
        };
        let Ok((resp_fut, mut send_s)) = send_req.send_request(req, false) else {
            panic!("send");
        };
        let Ok(resp) = resp_fut.await else {
            panic!("resp");
        };
        assert_eq!(resp.status().as_u16(), 200);
        let _ = send_s.send_data(Bytes::from_static(b"tt-h2-ok"), true);
        let mut body = resp.into_body();
        let Some(Ok(got)) = body.data().await else {
            panic!("body");
        };
        assert_eq!(got.as_ref(), b"tt-h2-ok");
        // Verify Buf trait stays used cleanly.
        let mut g = got;
        assert_eq!(g.remaining(), 8);
        g.advance(8);
        drop(body);
        drop(send_s);
        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
    }
}
