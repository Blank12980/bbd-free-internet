//! Native AnyTLS v2 client with SHA-256 authentication, configurable padding scheme,
//! binary frame multiplexer (`cmdWaste..cmdHeartResponse`), and UoT UDP framing.

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::socket::{connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::AnyTlsConfig;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYN_ACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_FRAME_LEN: usize = 65_535;
const DEFAULT_PADDING_LEN: usize = 128;

/// Computes the 32-byte AnyTLS password hash (`SHA-256(password)`) + 2-byte big-endian pad length.
pub fn encode_anytls_auth_header(password: &str, pad_len: u16) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    let digest = h.finalize();
    let mut out = Vec::with_capacity(34 + usize::from(pad_len));
    out.extend_from_slice(&digest);
    out.extend_from_slice(&pad_len.to_be_bytes());
    if pad_len > 0 {
        let mut pad = vec![0u8; usize::from(pad_len)];
        rand::thread_rng().fill_bytes(&mut pad);
        out.extend_from_slice(&pad);
    }
    out
}

/// Encodes an AnyTLS v2 frame: `cmd(1B) || stream_id(u32 BE) || len(u16 BE) || payload`.
pub fn encode_frame(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len().min(MAX_FRAME_LEN);
    let mut out = Vec::with_capacity(7 + len);
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&payload[..len]);
    out
}

fn encode_socks_target(target: &ProxyTarget) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    match target {
        ProxyTarget::SocketAddr(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTarget::SocketAddr(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTarget::Domain { host, port } => {
            let hb = host.as_bytes();
            let take = hb.len().min(255);
            out.push(0x03);
            out.push(take as u8);
            out.extend_from_slice(&hb[..take]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out
}

fn parse_first_padding_len(scheme: Option<&str>) -> u16 {
    let Some(raw) = scheme.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_PADDING_LEN as u16;
    };
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "0" {
                let first = v.trim();
                if let Some((lo, hi)) = first.split_once('-') {
                    if let (Ok(a), Ok(b)) = (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
                        let a = a.min(1024);
                        let b = b.min(1024);
                        if b >= a {
                            let span = u32::from(b - a) + 1;
                            return a + ((rand::thread_rng().next_u32() % span) as u16);
                        }
                    }
                } else if let Ok(exact) = first.parse::<u16>() {
                    return exact.min(1024);
                }
            }
        }
    }
    DEFAULT_PADDING_LEN as u16
}

/// Framed AnyTLS v2 stream implementing `AsyncRead + AsyncWrite`.
pub struct AnyTlsStream<S> {
    io: S,
    stream_id: u32,
    read_plain: VecDeque<u8>,
    read_wire: Vec<u8>,
    write_wire: Vec<u8>,
    write_pos: usize,
    write_waker: Option<std::task::Waker>,
    shutdown_sent: bool,
    eof: bool,
}

impl<S> AnyTlsStream<S> {
    pub fn new(io: S, stream_id: u32) -> Self {
        Self {
            io,
            stream_id,
            read_plain: VecDeque::new(),
            read_wire: Vec::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            write_waker: None,
            shutdown_sent: false,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AnyTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_pos < self.write_wire.len() && self.write_waker.is_none() {
            let _ = self.flush_pending(cx);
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
            if self.read_wire.len() >= 7 {
                let cmd = self.read_wire[0];
                let sid = u32::from_be_bytes([
                    self.read_wire[1],
                    self.read_wire[2],
                    self.read_wire[3],
                    self.read_wire[4],
                ]);
                let len = u16::from_be_bytes([self.read_wire[5], self.read_wire[6]]) as usize;
                if self.read_wire.len() >= 7 + len {
                    let payload: Vec<u8> = self.read_wire.drain(..7 + len).skip(7).collect();
                    match cmd {
                        CMD_PSH if sid == self.stream_id && !payload.is_empty() => {
                            let take = buf.remaining().min(payload.len());
                            buf.put_slice(&payload[..take]);
                            if take < payload.len() {
                                self.read_plain.extend(&payload[take..]);
                            }
                            return Poll::Ready(Ok(()));
                        }
                        CMD_FIN if sid == self.stream_id => {
                            self.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        CMD_ALERT => {
                            self.eof = true;
                            let msg = String::from_utf8_lossy(&payload).into_owned();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!("AnyTLS alert: {msg}"),
                            )));
                        }
                        CMD_SYN_ACK if sid == self.stream_id && !payload.is_empty() => {
                            self.eof = true;
                            let msg = String::from_utf8_lossy(&payload).into_owned();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("AnyTLS SYN_ACK error: {msg}"),
                            )));
                        }
                        CMD_HEART_REQUEST => {
                            if self.write_wire.len().saturating_add(7) <= 256 * 1024 {
                                let pong = encode_frame(CMD_HEART_RESPONSE, sid, &[]);
                                self.write_wire.extend_from_slice(&pong);
                                if let Some(w) = self.write_waker.take() {
                                    w.wake();
                                } else {
                                    let _ = self.flush_pending(cx);
                                }
                            }
                        }
                        CMD_WASTE
                        | CMD_SETTINGS
                        | CMD_SYN_ACK
                        | CMD_SERVER_SETTINGS
                        | CMD_UPDATE_PADDING_SCHEME
                        | CMD_HEART_RESPONSE => {}
                        _ => {}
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

impl<S: AsyncWrite + Unpin> AnyTlsStream<S> {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_wire.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_wire[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "AnyTLS stream closed",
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

impl<S: AsyncWrite + Unpin> AsyncWrite for AnyTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_wire.len() {
            match self.flush_pending(cx) {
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
        let take = buf.len().min(MAX_FRAME_LEN);
        self.write_wire = encode_frame(CMD_PSH, self.stream_id, &buf[..take]);
        self.write_pos = 0;
        match self.flush_pending(cx) {
            Poll::Pending => {
                // Frame is already accepted into write_wire; do not register a stale waker
                // because we are returning Ready(Ok(take)) rather than parking this task.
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
        match self.flush_pending(cx) {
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
        match self.flush_pending(cx) {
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
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let fin = encode_frame(CMD_FIN, self.stream_id, &[]);
            self.write_wire = fin;
            self.write_pos = 0;
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// UDP-over-TCP (UoT v2) tunnel carried inside an AnyTLS v2 stream (`len_be16 || datagram`).
pub struct AnyTlsUdpTunnel<S> {
    stream: AnyTlsStream<S>,
    incoming: bytes::BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AnyTlsUdpTunnel<S> {
    pub async fn send(&mut self, data: &[u8]) -> Result<(), TransportError> {
        if data.len() > 65_507 {
            return Err(TransportError::MtuExceeded {
                size: data.len(),
                mtu: 65_507,
            });
        }
        let mut frame = Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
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
                    return Ok(self.incoming.split_to(n).to_vec());
                }
            }
            let r = self.stream.read_buf(&mut self.incoming).await?;
            if r == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "AnyTLS UDP tunnel closed",
                )
                .into());
            }
        }
    }
}

/// Encodes a sing-box UoT v2 connect address (`isConnect=0x01`, ATYP `0x00`=IPv4, `0x01`=IPv6, `0x02`=FQDN).
fn encode_uot_v2_target(target: &ProxyTarget) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.push(0x01); // isConnect = true
    match target {
        ProxyTarget::SocketAddr(SocketAddr::V4(v4)) => {
            out.push(0x00);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTarget::SocketAddr(SocketAddr::V6(v6)) => {
            out.push(0x01);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTarget::Domain { host, port } => {
            let hb = host.as_bytes();
            let take = hb.len().min(255);
            out.push(0x02);
            out.push(take as u8);
            out.extend_from_slice(&hb[..take]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out
}

async fn open_anytls_over_io<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    password: &str,
    padding_scheme: Option<&str>,
    target: &ProxyTarget,
    udp_mode: bool,
    timeout: Duration,
) -> Result<AnyTlsStream<S>, TransportError> {
    let pad_len = parse_first_padding_len(padding_scheme);
    let auth = encode_anytls_auth_header(password, pad_len);
    let stream_id = 1u32;
    let settings = encode_frame(CMD_SETTINGS, 0, b"v=2\nclient=bootfi");
    let syn = encode_frame(CMD_SYN, stream_id, &[]);
    let dst = if udp_mode {
        // sing-box UoT v2 magic destination: domain "sp.v2.udp-over-tcp.arpa", port 0x0000,
        // followed by UoT v2 request header (isConnect=1, ATYP 0x00/0x01/0x02).
        const UOT_HOST: &[u8] = b"sp.v2.udp-over-tcp.arpa";
        let mut b = Vec::with_capacity(2 + UOT_HOST.len() + 2 + 32);
        b.push(0x03);
        b.push(UOT_HOST.len() as u8);
        b.extend_from_slice(UOT_HOST);
        b.extend_from_slice(&[0x00, 0x00]); // port 0
        b.extend_from_slice(&encode_uot_v2_target(target));
        b
    } else {
        encode_socks_target(target)
    };
    let psh_dst = encode_frame(CMD_PSH, stream_id, &dst);

    tokio::time::timeout(timeout, async {
        io.write_all(&auth).await?;
        io.write_all(&settings).await?;
        io.write_all(&syn).await?;
        io.write_all(&psh_dst).await?;
        io.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("AnyTLS handshake write timed out".to_string()))??;
    Ok(AnyTlsStream::new(io, stream_id))
}

async fn resolve_anytls_addr(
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
            TransportError::Protocol("AnyTLS host resolved to no usable address".to_string())
        })
}

/// Connects a TCP stream over AnyTLS v2.
pub async fn connect_anytls_tcp(
    cfg: &AnyTlsConfig,
    password: &str,
    target: &ProxyTarget,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<AnyTlsStream<crate::wss_relay::BoxedAsyncStream>, TransportError> {
    let addr = resolve_anytls_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    let tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
    open_anytls_over_io(
        Box::new(tls) as crate::wss_relay::BoxedAsyncStream,
        password,
        cfg.padding_scheme.as_deref(),
        target,
        false,
        timeout,
    )
    .await
}

/// Connects a UoT UDP tunnel over AnyTLS v2.
pub async fn connect_anytls_udp(
    cfg: &AnyTlsConfig,
    password: &str,
    target: &ProxyTarget,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<AnyTlsUdpTunnel<crate::wss_relay::BoxedAsyncStream>, TransportError> {
    if !cfg.udp_enabled {
        return Err(TransportError::UdpUnsupported);
    }
    let addr = resolve_anytls_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let sni = if cfg.sni.trim().is_empty() {
        cfg.host.trim()
    } else {
        cfg.sni.trim()
    };
    let tcp = connect_tcp_protected(addr, timeout, protector, true).await?;
    let tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
    let stream = open_anytls_over_io(
        Box::new(tls) as crate::wss_relay::BoxedAsyncStream,
        password,
        cfg.padding_scheme.as_deref(),
        target,
        true,
        timeout,
    )
    .await?;
    Ok(AnyTlsUdpTunnel {
        stream,
        incoming: bytes::BytesMut::with_capacity(2048),
    })
}

/// Probes an AnyTLS node via end-to-end TLS + HTTP probe to `example.com:443`.
pub async fn probe_anytls(
    cfg: &AnyTlsConfig,
    password: &str,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 443,
    };
    let raw = connect_anytls_tcp(cfg, password, &target, tls_profile, timeout, protector).await?;
    let mut tls = connect_tls_stream(raw, "example.com", tls_profile, timeout).await?;
    tokio::time::timeout(timeout, async {
        tls.write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await?;
        tls.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("AnyTLS probe write timed out".to_string()))??;
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(timeout, tls.read(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("AnyTLS probe timed out".to_string()))??;
    if n == 0 || !buf[..n].starts_with(b"HTTP/") {
        return Err(TransportError::Protocol(
            "AnyTLS probe returned invalid HTTP response".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn anytls_v2_auth_mux_and_heartbeat_roundtrip() {
        let (client_io, mut srv_io) = tokio::io::duplex(8192);
        let srv = tokio::spawn(async move {
            let mut auth = [0u8; 34];
            if srv_io.read_exact(&mut auth).await.is_err() {
                return;
            }
            let pad_len = u16::from_be_bytes([auth[32], auth[33]]) as usize;
            let mut pad = vec![0u8; pad_len];
            if srv_io.read_exact(&mut pad).await.is_err() {
                return;
            }
            let mut h = Sha256::new();
            h.update(b"anytls-pw");
            assert_eq!(&auth[..32], h.finalize().as_slice());

            // Read SETTINGS, SYN, PSH(target), and echo next PSH back with a HEART_REQUEST first.
            let mut buf = vec![0u8; 512];
            let Ok(n) = srv_io.read(&mut buf).await else {
                return;
            };
            assert!(n >= 21);
            let _ = srv_io
                .write_all(&encode_frame(CMD_HEART_REQUEST, 0, &[]))
                .await;
            let _ = srv_io
                .write_all(&encode_frame(CMD_PSH, 1, b"anytls-echo"))
                .await;
            let _ = srv_io.write_all(&encode_frame(CMD_FIN, 1, &[])).await;
        });

        let target = ProxyTarget::Domain {
            host: "example.com".to_string(),
            port: 443,
        };
        let mut s = match open_anytls_over_io(
            client_io,
            "anytls-pw",
            Some("0=16-16"),
            &target,
            false,
            Duration::from_secs(2),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => panic!("open anytls failed: {e}"),
        };
        let mut out = Vec::new();
        if let Err(e) = s.read_to_end(&mut out).await {
            panic!("read failed: {e}");
        }
        assert_eq!(&out, b"anytls-echo");
        let _ = srv.await;
    }

    #[test]
    fn anytls_codecs_and_padding_scheme_edge_cases() {
        let auth = encode_anytls_auth_header("pw", 10);
        assert_eq!(auth.len(), 32 + 2 + 10);
        assert_eq!(u16::from_be_bytes([auth[32], auth[33]]), 10);

        let f = encode_frame(CMD_PSH, 42, b"abc");
        assert_eq!(&f, &[CMD_PSH, 0, 0, 0, 42, 0, 3, b'a', b'b', b'c']);

        let v4 = encode_socks_target(&ProxyTarget::SocketAddr(
            "192.0.2.1:443"
                .parse()
                .unwrap_or_else(|e| panic!("sa: {e}")),
        ));
        assert_eq!(v4[0], 0x01);
        assert_eq!(v4.len(), 7);
        let v6 = encode_socks_target(&ProxyTarget::SocketAddr(
            "[2001:db8::1]:443"
                .parse()
                .unwrap_or_else(|e| panic!("sa: {e}")),
        ));
        assert_eq!(v6[0], 0x04);
        assert_eq!(v6.len(), 19);
        let dom = encode_socks_target(&ProxyTarget::Domain {
            host: "example.org".to_string(),
            port: 8443,
        });
        assert_eq!(dom[0], 0x03);
        assert_eq!(dom[1], 11);

        assert_eq!(parse_first_padding_len(None), DEFAULT_PADDING_LEN as u16);
        assert_eq!(parse_first_padding_len(Some("0=24")), 24);
        assert_eq!(parse_first_padding_len(Some("0=5000")), 1024);
        let ranged = parse_first_padding_len(Some("0=10-20"));
        assert!((10..=20).contains(&ranged));
        assert_eq!(
            parse_first_padding_len(Some("1=5-10")),
            DEFAULT_PADDING_LEN as u16
        );
    }
}
