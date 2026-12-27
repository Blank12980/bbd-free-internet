//! AdGuard TrustTunnel client (HTTP/3 & HTTP/2 `CONNECT` + UDP-over-HTTP with `Auto` H3→H2 fallback).

use crate::error::TransportError;
use crate::hysteria2::build_quic_client_config;
use crate::proxy::ProxyTarget;
use crate::socket::{connect_tcp_protected, create_protected_quinn_endpoint, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{TrustTunnelConfig, TrustTunnelProtocol};
use bytes::{Buf, Bytes, BytesMut};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use super::stream::*;

pub(super) async fn connect_tt_h2(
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
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                TtUplinkMsg::Data(chunk) => {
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
                    let res = send_stream
                        .send_data(Bytes::new(), true)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
                    let _ = reply.send(res);
                    return;
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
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
        h3_handle: None,
    })
}

pub(super) async fn connect_tt_h3(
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
    let driver_task = tokio::spawn(async move {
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
        while let Some(msg) = tx_rx.recv().await {
            match msg {
                TtUplinkMsg::Data(chunk) => {
                    if send_s.send_data(Bytes::from(chunk)).await.is_err() {
                        return;
                    }
                }
                TtUplinkMsg::Flush(reply) => {
                    let _ = reply.send(Ok(()));
                }
                TtUplinkMsg::Close(reply) => {
                    let res = send_s
                        .finish()
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()));
                    let _ = reply.send(res);
                    return;
                }
            }
        }
        let _ = send_s.finish().await;
    });
    let reader = tokio::spawn(async move {
        let _keep_send_req = send_req;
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
        h3_handle: Some((ep, conn, driver_task)),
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
