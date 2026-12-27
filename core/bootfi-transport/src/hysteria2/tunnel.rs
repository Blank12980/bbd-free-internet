//! Native Hysteria2 client over QUIC / HTTP/3 (`quinn` + `h3` + `h3-quinn`).
//!
//! Features:
//! - Optional Salamander UDP obfuscation (`BLAKE2b-256(password || salt8)` repeating XOR)
//! - Optional UDP port hopping (`port_hopping = "20000-20099,30000"`)
//! - Optional leaf-certificate SHA-256 pin verifier (`pin_sha256_hex`)
//! - HTTP/3 authentication (`POST https://hysteria/auth`, expects status `233`)
//! - TCP bidirectional stream framing (`varint(0x401) || addr || padding`)
//! - RFC 9221 QUIC datagram UDP relay (`session_id || packet_id || frag || addr || pad || payload`)

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::socket::{
    bind_std_udp_protected, create_protected_quinn_endpoint_with_socket, SocketProtector,
};
use crate::tls::TlsClientProfile;
use crate::varint;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::io::{self};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::salamander_tls::*;

pub(super) fn format_target_addr(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::SocketAddr(sa) => match sa.ip() {
            IpAddr::V4(ip) => format!("{ip}:{}", sa.port()),
            IpAddr::V6(ip) => format!("[{ip}]:{}", sa.port()),
        },
        ProxyTarget::Domain { host, port } => format!("{host}:{port}"),
    }
}

pub(super) fn encode_hy2_tcp_req(addr: &str) -> Vec<u8> {
    let ab = addr.as_bytes();
    let mut out = Vec::with_capacity(16 + ab.len());
    varint::put(&mut out, HY2_TCP_REQ_ID as u32);
    varint::put(&mut out, ab.len() as u32);
    out.extend_from_slice(ab);
    varint::put(&mut out, 0); // padding length = 0
    out
}

pub(super) fn encode_hy2_udp_fragment(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let ab = addr.as_bytes();
    let mut out = Vec::with_capacity(12 + ab.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    varint::put(&mut out, ab.len() as u32);
    out.extend_from_slice(ab);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
pub(super) fn decode_hy2_udp_datagram(raw: &[u8], expected_session: u32) -> Option<Vec<u8>> {
    let mut r = FragReassembler::default();
    r.push(raw, expected_session)
}

pub(super) type FragEntry = (u8, usize, Instant, Vec<Option<Vec<u8>>>);

#[derive(Default)]
pub(super) struct FragReassembler {
    pub(super) inflight: HashMap<u16, FragEntry>,
}

impl FragReassembler {
    pub(super) fn push(&mut self, raw: &[u8], expected_session: u32) -> Option<Vec<u8>> {
        if raw.len() < 9 {
            return None;
        }
        let sid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if sid != expected_session {
            return None;
        }
        let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        if frag_count == 0 || frag_id >= frag_count || frag_count > 64 {
            return None;
        }
        let mut cur = &raw[8..];
        let addr_len = usize::try_from(varint::take(&mut cur)?).ok()?;
        if cur.len() < addr_len {
            return None;
        }
        let payload = &cur[addr_len..];
        if frag_count == 1 {
            return Some(payload.to_vec());
        }
        let now = Instant::now();
        self.inflight
            .retain(|_, (_, _, ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(5));
        if self.inflight.len() >= 16 && !self.inflight.contains_key(&pkt_id) {
            if let Some(oldest) = self
                .inflight
                .iter()
                .min_by_key(|(_, (_, _, ts, _))| *ts)
                .map(|(k, _)| *k)
            {
                self.inflight.remove(&oldest);
            }
        }
        let entry = self
            .inflight
            .entry(pkt_id)
            .or_insert_with(|| (frag_count, 0, now, vec![None; usize::from(frag_count)]));
        if entry.0 != frag_count {
            self.inflight.remove(&pkt_id);
            return None;
        }
        let idx = usize::from(frag_id);
        if entry.3[idx].is_none() {
            if entry.1.saturating_add(payload.len()) > 65_536 {
                self.inflight.remove(&pkt_id);
                return None;
            }
            entry.1 = entry.1.saturating_add(payload.len());
            entry.3[idx] = Some(payload.to_vec());
        }
        if entry.3.iter().all(Option::is_some) {
            let (_, total, _, parts) = self.inflight.remove(&pkt_id)?;
            let mut full = Vec::with_capacity(total);
            for p in parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Some(full);
        }
        None
    }
}

/// Duplex TCP stream over a single Hysteria2 QUIC bidirectional stream.
pub struct Hysteria2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    keep_alive: (
        quinn::Endpoint,
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
    ),
    pending_read: VecDeque<u8>,
}

impl Drop for Hysteria2Stream {
    fn drop(&mut self) {
        self.keep_alive.1.close(0u32.into(), b"stream_drop");
        self.keep_alive.3.abort();
    }
}

impl AsyncRead for Hysteria2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending_read.is_empty() {
            let take = buf.remaining().min(self.pending_read.len());
            let (h, t) = self.pending_read.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
            }
            self.pending_read.drain(..take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// UDP datagram tunnel over Hysteria2 RFC 9221 QUIC datagrams.
pub struct Hysteria2UdpTunnel {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _h3_send_req: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: tokio::task::JoinHandle<()>,
    session_id: u32,
    next_pkt_id: AtomicU16,
    target_addr: String,
    reassembler: Mutex<FragReassembler>,
}

impl Drop for Hysteria2UdpTunnel {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"udp_drop");
        self.driver_task.abort();
    }
}

impl Hysteria2UdpTunnel {
    pub fn send(&self, payload: &[u8]) -> Result<(), TransportError> {
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let hdr_overhead = 12 + self.target_addr.len();
        let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
        if hdr_overhead + payload.len() <= max_dgram {
            let dgram =
                encode_hy2_udp_fragment(self.session_id, pkt_id, 0, 1, &self.target_addr, payload);
            return self
                .conn
                .send_datagram(Bytes::from(dgram))
                .map_err(|e| TransportError::Protocol(format!("Hysteria2 UDP send failed: {e}")));
        }
        let max_chunk = max_dgram.saturating_sub(hdr_overhead).max(1);
        let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
        if chunks.len() > 64 {
            return Err(TransportError::MtuExceeded {
                size: payload.len(),
                mtu: max_chunk.saturating_mul(64).min(usize::from(u16::MAX)) as u16,
            });
        }
        let frag_count = chunks.len() as u8;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let dgram = encode_hy2_udp_fragment(
                self.session_id,
                pkt_id,
                i as u8,
                frag_count,
                &self.target_addr,
                chunk,
            );
            self.conn
                .send_datagram(Bytes::from(dgram))
                .map_err(|e| TransportError::Protocol(format!("Hysteria2 UDP send failed: {e}")))?;
        }
        Ok(())
    }

    pub async fn recv(&self) -> Result<Vec<u8>, TransportError> {
        loop {
            let raw =
                self.conn.read_datagram().await.map_err(|e| {
                    TransportError::Protocol(format!("Hysteria2 UDP recv failed: {e}"))
                })?;
            let maybe = self.reassembler.lock().push(&raw, self.session_id);
            if let Some(payload) = maybe {
                return Ok(payload);
            }
        }
    }
}

pub(super) async fn resolve_hy2_addr(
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
            TransportError::Protocol("Hysteria2 host resolved to no usable addresses".to_string())
        })
}

pub(super) async fn connect_and_auth_hy2(
    cfg: &bootfi_model::Hysteria2Config,
    password: &str,
    salamander_password: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<
    (
        quinn::Endpoint,
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        tokio::task::JoinHandle<()>,
    ),
    TransportError,
> {
    let remote = resolve_hy2_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let bind_addr: SocketAddr = if remote.is_ipv4() {
        "0.0.0.0:0"
            .parse()
            .map_err(|_| TransportError::InvalidConfig("invalid IPv4 bind address".to_string()))?
    } else {
        "[::]:0"
            .parse()
            .map_err(|_| TransportError::InvalidConfig("invalid IPv6 bind address".to_string()))?
    };
    let std_udp = bind_std_udp_protected(bind_addr, protector)?;
    let hop_ports = parse_port_hopping(cfg.port_hopping.as_deref(), cfg.port);
    let sal_key = salamander_password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec());
    let wrapped = SalamanderUdpSocket::wrap(std_udp, remote, hop_ports, sal_key)
        .map_err(TransportError::Io)?;
    let client_cfg = build_quic_client_config(
        &[b"h3"],
        cfg.pin_sha256_hex.as_deref(),
        cfg.insecure,
        tls_profile,
    )?;
    let endpoint = create_protected_quinn_endpoint_with_socket(client_cfg, wrapped)?;
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let conn = tokio::time::timeout(
        timeout,
        endpoint
            .connect(remote, sni)
            .map_err(|e| TransportError::InvalidConfig(format!("Hysteria2 connect config: {e}")))?,
    )
    .await
    .map_err(|_| TransportError::Timeout("Hysteria2 QUIC handshake timed out".to_string()))?
    .map_err(classify_quinn_connect_error)?;

    // HTTP/3 authentication handshake: POST https://hysteria/auth -> status 233.
    let (mut driver, mut send_req) = tokio::time::timeout(
        timeout,
        h3::client::new(h3_quinn::Connection::new(conn.clone())),
    )
    .await
    .map_err(|_| TransportError::Timeout("Hysteria2 H3 client init timed out".to_string()))?
    .map_err(|e| TransportError::Protocol(format!("Hysteria2 H3 client init failed: {e}")))?;
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let pad_len = (rand::thread_rng().next_u32() as usize) % (MAX_HY2_PAD + 1);
    let padding = "p".repeat(pad_len);
    let cc_rx = if cfg.down_mbps > 0 {
        (u64::from(cfg.down_mbps) * 125_000).to_string()
    } else {
        "0".to_string()
    };
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", cc_rx)
        .header("Hysteria-Padding", padding)
        .body(())
        .map_err(|e| TransportError::InvalidConfig(format!("Hysteria2 auth request: {e}")))?;
    let mut stream = tokio::time::timeout(timeout, send_req.send_request(req))
        .await
        .map_err(|_| TransportError::Timeout("Hysteria2 auth send timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("Hysteria2 auth send failed: {e}")))?;
    tokio::time::timeout(timeout, stream.finish())
        .await
        .map_err(|_| TransportError::Timeout("Hysteria2 auth finish timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("Hysteria2 auth finish failed: {e}")))?;
    let resp = tokio::time::timeout(timeout, stream.recv_response())
        .await
        .map_err(|_| TransportError::Timeout("Hysteria2 auth response timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("Hysteria2 auth response failed: {e}")))?;
    if resp.status().as_u16() != HY2_AUTH_STATUS {
        return Err(TransportError::Auth(format!(
            "Hysteria2 auth rejected (HTTP {})",
            resp.status().as_u16()
        )));
    }
    Ok((endpoint, conn, send_req, driver_task))
}

/// Connects a TCP stream over Hysteria2 (`0x401` bidirectional QUIC stream).
pub async fn connect_hysteria2_tcp(
    cfg: &bootfi_model::Hysteria2Config,
    password: &str,
    salamander_password: Option<&str>,
    target: &ProxyTarget,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Hysteria2Stream, TransportError> {
    let (endpoint, conn, send_req, driver_task) = connect_and_auth_hy2(
        cfg,
        password,
        salamander_password,
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| TransportError::Timeout("Hysteria2 open_bi timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("Hysteria2 open_bi failed: {e}")))?;
    let addr_str = format_target_addr(target);
    let req = encode_hy2_tcp_req(&addr_str);
    tokio::time::timeout(timeout, send.write_all(&req))
        .await
        .map_err(|_| TransportError::Timeout("Hysteria2 TCP req write timed out".to_string()))?
        .map_err(|e| TransportError::Protocol(format!("Hysteria2 TCP req write failed: {e}")))?;

    // Read response: status(1B) || varint(msg_len) || msg || varint(pad_len) || pad.
    let deadline = Instant::now() + timeout;
    let mut raw = BytesMut::with_capacity(64);
    let pending_read = loop {
        if raw.len() >= 2 {
            let status = raw[0];
            let mut cur = &raw[1..];
            if let Some(msg_len) = varint::take(&mut cur) {
                let Ok(msg_len) = usize::try_from(msg_len) else {
                    return Err(TransportError::Protocol(
                        "Hysteria2 TCP msg_len overflow".to_string(),
                    ));
                };
                if cur.len() >= msg_len {
                    let msg_bytes = &cur[..msg_len];
                    let after_msg = &cur[msg_len..];
                    let mut c2 = after_msg;
                    if let Some(pad_len) = varint::take(&mut c2) {
                        let Ok(pad_len) = usize::try_from(pad_len) else {
                            return Err(TransportError::Protocol(
                                "Hysteria2 TCP pad_len overflow".to_string(),
                            ));
                        };
                        if c2.len() >= pad_len {
                            if status != 0 {
                                let msg = String::from_utf8_lossy(msg_bytes);
                                return Err(TransportError::Protocol(format!(
                                    "Hysteria2 TCP rejected: {msg}"
                                )));
                            }
                            let leftover = c2[pad_len..].to_vec();
                            break VecDeque::from(leftover);
                        }
                    }
                }
            }
        }
        if raw.len() > MAX_HY2_HEADER_BYTES {
            return Err(TransportError::Protocol(
                "Hysteria2 TCP response header too large".to_string(),
            ));
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Hysteria2 TCP resp timed out".to_string(),
            ));
        }
        let mut tmp = [0u8; 256];
        let n = tokio::time::timeout(rem, recv.read(&mut tmp))
            .await
            .map_err(|_| TransportError::Timeout("Hysteria2 TCP resp timed out".to_string()))?
            .map_err(|e| TransportError::Protocol(format!("Hysteria2 TCP resp failed: {e}")))?
            .ok_or_else(|| TransportError::Protocol("Hysteria2 stream closed early".to_string()))?;
        raw.extend_from_slice(&tmp[..n]);
    };

    Ok(Hysteria2Stream {
        send,
        recv,
        keep_alive: (endpoint, conn, send_req, driver_task),
        pending_read,
    })
}

/// Connects a UDP relay session over Hysteria2 QUIC datagrams.
pub async fn connect_hysteria2_udp(
    cfg: &bootfi_model::Hysteria2Config,
    password: &str,
    salamander_password: Option<&str>,
    target: &ProxyTarget,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Hysteria2UdpTunnel, TransportError> {
    if !cfg.udp_enabled {
        return Err(TransportError::UdpUnsupported);
    }
    let (endpoint, conn, send_req, driver_task) = connect_and_auth_hy2(
        cfg,
        password,
        salamander_password,
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    static NEXT_SESSION: AtomicU32 = AtomicU32::new(1);
    let session_id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
    Ok(Hysteria2UdpTunnel {
        conn,
        _endpoint: endpoint,
        _h3_send_req: send_req,
        driver_task,
        session_id,
        next_pkt_id: AtomicU16::new(0),
        target_addr: format_target_addr(target),
        reassembler: Mutex::new(FragReassembler::default()),
    })
}

/// Probes a Hysteria2 node by completing QUIC + HTTP/3 auth handshake.
pub async fn probe_hysteria2(
    cfg: &bootfi_model::Hysteria2Config,
    password: &str,
    salamander_password: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let (_ep, conn, _sr, driver_task) = connect_and_auth_hy2(
        cfg,
        password,
        salamander_password,
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    conn.close(quinn::VarInt::from_u32(0), b"probe_ok");
    driver_task.abort();
    Ok(started.elapsed().as_millis() as u32)
}
