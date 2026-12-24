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
use blake2::{Blake2b, Digest};
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use rand::RngCore;
use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

const HY2_TCP_REQ_ID: u64 = 0x401;
const HY2_AUTH_STATUS: u16 = 233;
const MAX_HY2_PAD: usize = 64;
const MAX_HY2_HEADER_BYTES: usize = 4096;

/// Parses comma-separated ports or `lo-hi` ranges into a bounded port list (`<= 512`).
pub fn parse_port_hopping(spec: Option<&str>, fallback_port: u16) -> Vec<u16> {
    let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return vec![fallback_port];
    };
    let mut ports = Vec::new();
    for part in raw.split(',') {
        if ports.len() >= 512 {
            break;
        }
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if lo > 0 && hi >= lo {
                    let count = usize::from(hi - lo) + 1;
                    let step = (count / 512).max(1);
                    let mut cur = u32::from(lo);
                    while cur <= u32::from(hi) && ports.len() < 512 {
                        ports.push(cur as u16);
                        cur += step as u32;
                    }
                }
            }
        } else if let Ok(v) = p.parse::<u16>() {
            if v > 0 {
                ports.push(v);
            }
        }
    }
    if ports.is_empty() {
        vec![fallback_port]
    } else {
        ports
    }
}

/// Applies Salamander obfuscation (`salt8 || (payload XOR repeat(BLAKE2b-256(key || salt8)))`).
pub fn salamander_obfuscate(key: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut h = Blake2b256::new();
    h.update(key);
    h.update(salt);
    let mask = h.finalize();
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 31]);
    }
    out
}

/// Removes Salamander obfuscation in-place, returning `None` if datagram is shorter than 8 bytes.
pub fn salamander_deobfuscate(key: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let salt = &packet[..8];
    let mut h = Blake2b256::new();
    h.update(key);
    h.update(salt);
    let mask = h.finalize();
    let mut out = Vec::with_capacity(packet.len() - 8);
    for (i, &b) in packet[8..].iter().enumerate() {
        out.push(b ^ mask[i & 31]);
    }
    Some(out)
}

/// `AsyncUdpSocket` wrapper implementing Hysteria2 Salamander obfuscation and port hopping.
/// Disables GSO/GRO (`max_transmit_segments = 1`, `max_receive_segments = 1`) to preserve framing.
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    canonical_peer: SocketAddr,
    hop_ports: Vec<u16>,
    hop_cursor: AtomicUsize,
    last_hop: Mutex<Instant>,
    salamander_key: Option<Vec<u8>>,
}

const HOP_INTERVAL: Duration = Duration::from_secs(20);

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("canonical_peer", &self.canonical_peer)
            .field("hop_ports_len", &self.hop_ports.len())
            .field("salamander_enabled", &self.salamander_key.is_some())
            .finish()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn disable_udp_gro_fd(fd: std::os::unix::io::RawFd) {
    const UDP_GRO: libc::c_int = 104;
    let zero: libc::c_int = 0;
    // SAFETY: `fd` is an active UDP socket descriptor kept open by `inner`.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_UDP,
            UDP_GRO,
            (&zero as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

impl SalamanderUdpSocket {
    pub fn wrap(
        std_udp: std::net::UdpSocket,
        canonical_peer: SocketAddr,
        hop_ports: Vec<u16>,
        salamander_key: Option<Vec<u8>>,
    ) -> io::Result<Arc<Self>> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let raw_fd = {
            use std::os::unix::io::AsRawFd;
            std_udp.as_raw_fd()
        };
        let rt = quinn::TokioRuntime;
        let inner = rt.wrap_udp_socket(std_udp)?;
        // Disable UDP_GRO *after* quinn-udp initializes the socket, because
        // `UdpSocketState::new` unconditionally re-enables UDP_GRO = 1 on Linux/Android.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        disable_udp_gro_fd(raw_fd);
        Ok(Arc::new(Self {
            inner,
            canonical_peer,
            hop_ports: if hop_ports.is_empty() {
                vec![canonical_peer.port()]
            } else {
                hop_ports
            },
            hop_cursor: AtomicUsize::new(0),
            last_hop: Mutex::new(Instant::now()),
            salamander_key,
        }))
    }

    pub fn advance_hop_port(&self) -> u16 {
        if self.hop_ports.len() <= 1 {
            return self.canonical_peer.port();
        }
        let next = self.hop_cursor.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last_hop.lock() = Instant::now();
        self.hop_ports[next % self.hop_ports.len()]
    }

    fn current_hop_addr(&self, dest: SocketAddr) -> SocketAddr {
        if self.hop_ports.len() <= 1 || dest.ip() != self.canonical_peer.ip() {
            return dest;
        }
        if self.last_hop.lock().elapsed() >= HOP_INTERVAL {
            let port = self.advance_hop_port();
            return SocketAddr::new(dest.ip(), port);
        }
        let idx = self.hop_cursor.load(Ordering::Relaxed) % self.hop_ports.len();
        SocketAddr::new(dest.ip(), self.hop_ports[idx])
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dest = self.current_hop_addr(transmit.destination);
        let Some(ref key) = self.salamander_key else {
            let fwd = Transmit {
                destination: dest,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            return self.inner.try_send(&fwd);
        };
        let mut salt = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut salt);
        let obf = salamander_obfuscate(key, &salt, transmit.contents);
        let fwd = Transmit {
            destination: dest,
            ecn: transmit.ecn,
            contents: &obf,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&fwd)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        for i in 0..n {
            if self.hop_ports.len() > 1 && meta[i].addr.ip() == self.canonical_peer.ip() {
                meta[i].addr = self.canonical_peer;
            }
            if let Some(ref key) = self.salamander_key {
                let raw_len = meta[i].len.min(bufs[i].len());
                let stride = if meta[i].stride > 0 && meta[i].stride < raw_len {
                    meta[i].stride
                } else {
                    raw_len
                };
                if let Some(plain) = salamander_deobfuscate(key, &bufs[i][..stride]) {
                    let plen = plain.len();
                    bufs[i][..plen].copy_from_slice(&plain);
                    meta[i].len = plen;
                    meta[i].stride = plen;
                } else {
                    meta[i].len = 0;
                    meta[i].stride = 0;
                }
            }
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

#[derive(Debug)]
struct PinnedSha256Verifier {
    pin: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = digest(&SHA256, end_entity.as_ref());
        if got.as_ref() == self.pin.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "Hysteria2 leaf certificate SHA-256 pin mismatch".to_string(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct AcceptAnyCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn classify_quinn_connect_error(err: quinn::ConnectionError) -> TransportError {
    let msg = err.to_string();
    let is_cert = msg.contains("certificate")
        || msg.contains("UnknownIssuer")
        || msg.contains("NotValidForName")
        || msg.contains("Expired")
        || msg.contains("InvalidCertificate")
        || msg.contains("pin mismatch");
    if is_cert {
        TransportError::TlsCert(msg)
    } else {
        TransportError::Protocol(format!("QUIC handshake failed: {msg}"))
    }
}

pub(crate) fn build_quic_client_config(
    alpn: &[&[u8]],
    pin_sha256_hex: Option<&str>,
    insecure: bool,
    tls_profile: &TlsClientProfile,
) -> Result<quinn::ClientConfig, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = if let Some(pin_raw) = pin_sha256_hex.map(str::trim).filter(|s| !s.is_empty())
    {
        let clean: String = pin_raw.chars().filter(|c| *c != ':').collect();
        let pin_bytes = hex::decode(&clean).map_err(|e| {
            TransportError::InvalidConfig(format!("invalid Hysteria2 pin_sha256: {e}"))
        })?;
        if pin_bytes.len() != 32 {
            return Err(TransportError::InvalidConfig(
                "Hysteria2 pin_sha256 must decode to 32 bytes".to_string(),
            ));
        }
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&pin_bytes);
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TransportError::Protocol(format!("rustls TLS 1.3 setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier { pin, provider }))
            .with_no_client_auth()
    } else if insecure {
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TransportError::Protocol(format!("rustls TLS 1.3 setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        let mut root_store = crate::tls::base_root_store().clone();
        for pem in &tls_profile.extra_roots_pem {
            crate::tls::load_pem_certs_into(&mut root_store, pem);
        }
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TransportError::Protocol(format!("rustls TLS 1.3 setup failed: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| TransportError::Protocol(format!("Quinn rustls config failed: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .unwrap_or(quinn::IdleTimeout::from(quinn::VarInt::from_u32(30_000))),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

fn format_target_addr(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::SocketAddr(sa) => match sa.ip() {
            IpAddr::V4(ip) => format!("{ip}:{}", sa.port()),
            IpAddr::V6(ip) => format!("[{ip}]:{}", sa.port()),
        },
        ProxyTarget::Domain { host, port } => format!("{host}:{port}"),
    }
}

fn encode_hy2_tcp_req(addr: &str) -> Vec<u8> {
    let ab = addr.as_bytes();
    let mut out = Vec::with_capacity(16 + ab.len());
    varint::put(&mut out, HY2_TCP_REQ_ID as u32);
    varint::put(&mut out, ab.len() as u32);
    out.extend_from_slice(ab);
    varint::put(&mut out, 0); // padding length = 0
    out
}

fn encode_hy2_udp_fragment(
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
fn decode_hy2_udp_datagram(raw: &[u8], expected_session: u32) -> Option<Vec<u8>> {
    let mut r = FragReassembler::default();
    r.push(raw, expected_session)
}

type FragEntry = (u8, usize, Instant, Vec<Option<Vec<u8>>>);

#[derive(Default)]
struct FragReassembler {
    inflight: HashMap<u16, FragEntry>,
}

impl FragReassembler {
    fn push(&mut self, raw: &[u8], expected_session: u32) -> Option<Vec<u8>> {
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
    _keep_alive: (
        quinn::Endpoint,
        quinn::Connection,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    ),
    pending_read: VecDeque<u8>,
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
    session_id: u32,
    next_pkt_id: AtomicU16,
    target_addr: String,
    reassembler: Mutex<FragReassembler>,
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

async fn resolve_hy2_addr(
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

async fn connect_and_auth_hy2(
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
    tokio::spawn(async move {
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
    Ok((endpoint, conn, send_req))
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
    let (endpoint, conn, send_req) = connect_and_auth_hy2(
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
        _keep_alive: (endpoint, conn, send_req),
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
    let (endpoint, conn, send_req) = connect_and_auth_hy2(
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
    let (_ep, conn, _sr) = connect_and_auth_hy2(
        cfg,
        password,
        salamander_password,
        tls_profile,
        timeout,
        protector,
    )
    .await?;
    conn.close(quinn::VarInt::from_u32(0), b"probe_ok");
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;

    #[test]
    fn salamander_and_port_hopping_roundtrip() {
        let key = b"super-secret-salamander";
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let payload = b"quic-initial-packet-bytes";
        let obf = salamander_obfuscate(key, &salt, payload);
        assert_eq!(obf.len(), 8 + payload.len());
        assert_ne!(&obf[8..], payload);
        assert_eq!(
            salamander_deobfuscate(key, &obf).as_deref(),
            Some(payload.as_slice())
        );
        assert_eq!(salamander_deobfuscate(key, &[1, 2, 3]), None);

        let ports = parse_port_hopping(Some("20000-20003,30000"), 443);
        assert_eq!(ports, vec![20000, 20001, 20002, 20003, 30000]);
        assert_eq!(parse_port_hopping(None, 443), vec![443]);
    }

    #[test]
    fn hy2_udp_datagram_roundtrip_filters_session() {
        let d = encode_hy2_udp_fragment(77, 3, 0, 1, "1.1.1.1:53", b"dnsq");
        assert_eq!(
            decode_hy2_udp_datagram(&d, 77).as_deref(),
            Some(&b"dnsq"[..])
        );
        assert_eq!(decode_hy2_udp_datagram(&d, 78), None);
        // Multi-fragment reassembly out-of-order.
        let mut r = FragReassembler::default();
        let f1 = encode_hy2_udp_fragment(9, 10, 1, 2, "1.1.1.1:53", b"world");
        let f0 = encode_hy2_udp_fragment(9, 10, 0, 2, "1.1.1.1:53", b"hello ");
        assert!(r.push(&f1, 9).is_none());
        assert_eq!(r.push(&f0, 9).as_deref(), Some(&b"hello world"[..]));
    }

    #[tokio::test]
    async fn hysteria2_auth_and_tcp_stream_roundtrip_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let Ok(cert) = build_self_signed_test_cert("localhost") else {
            panic!("cert gen failed");
        };
        let pin_hex = hex::encode(digest(&SHA256, cert.0.as_ref()).as_ref());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap_or_else(|e| panic!("srv tls: {e}"))
            .with_no_client_auth()
            .with_single_cert(vec![cert.0], cert.1)
            .unwrap_or_else(|e| panic!("single cert: {e}"));
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls)
            .unwrap_or_else(|e| panic!("quic srv: {e}"));
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
        let Ok(bind_addr) = "127.0.0.1:0".parse::<SocketAddr>() else {
            panic!("bind addr");
        };
        let Ok(srv_ep) = quinn::Endpoint::server(srv_cfg, bind_addr) else {
            panic!("server ep");
        };
        let Ok(srv_addr) = srv_ep.local_addr() else {
            panic!("local addr");
        };

        let srv_task = tokio::spawn(async move {
            let Some(incoming) = srv_ep.accept().await else {
                return;
            };
            let Ok(conn) = incoming.await else {
                return;
            };
            let h3_conn = h3_quinn::Connection::new(conn.clone());
            let Ok(mut srv_h3) = h3::server::Connection::<_, Bytes>::new(h3_conn).await else {
                return;
            };
            let Ok(Some(resolver)) = srv_h3.accept().await else {
                return;
            };
            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            let ok = req
                .headers()
                .get("Hysteria-Auth")
                .and_then(|v| v.to_str().ok())
                == Some("pw-ok");
            let status = if ok { HY2_AUTH_STATUS } else { 401 };
            let Ok(resp) = http::Response::builder().status(status).body(()) else {
                return;
            };
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            if !ok {
                return;
            }
            if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let mut hdr = [0u8; 64];
                let _ = recv.read(&mut hdr).await;
                let _ = send.write_all(&[0u8, 0u8, 0u8]).await;
                let mut buf = [0u8; 64];
                if let Ok(Some(n)) = recv.read(&mut buf).await {
                    let _ = send.write_all(&buf[..n]).await;
                }
                let _ = send.finish();
                let _ = send.stopped().await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let cfg = bootfi_model::Hysteria2Config {
            host: "127.0.0.1".to_string(),
            port: srv_addr.port(),
            port_hopping: None,
            password_ref: "hy2_pw".to_string(),
            salamander_password_ref: None,
            sni: "localhost".to_string(),
            pin_sha256_hex: Some(pin_hex),
            insecure: false,
            up_mbps: 10,
            down_mbps: 50,
            allow_ipv6: false,
            udp_enabled: true,
        };
        let target = ProxyTarget::Domain {
            host: "example.com".to_string(),
            port: 80,
        };
        let mut s = match connect_hysteria2_tcp(
            &cfg,
            "pw-ok",
            None,
            &target,
            &TlsClientProfile::default(),
            Duration::from_secs(3),
            &NoopProtector,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => panic!("hy2 tcp connect failed: {e}"),
        };
        if let Err(e) = s.write_all(b"hy2-ping").await {
            panic!("write failed: {e}");
        }
        let mut out = [0u8; 8];
        if let Err(e) = s.read_exact(&mut out).await {
            panic!("read failed: {e}");
        }
        assert_eq!(&out, b"hy2-ping");
        let _ = srv_task.await;
    }

    pub(crate) fn build_self_signed_test_cert(
        _cn: &str,
    ) -> Result<
        (
            CertificateDer<'static>,
            rustls_pki_types::PrivateKeyDer<'static>,
        ),
        TransportError,
    > {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| TransportError::Protocol("ed25519 keygen failed".to_string()))?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| TransportError::Protocol("ed25519 parse failed".to_string()))?;
        let pub_bytes = kp.public_key().as_ref();

        // Build minimal valid DER X.509 v3 self-signed Ed25519 certificate.
        fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 128 {
                out.push(val.len() as u8);
            } else if val.len() < 256 {
                out.push(0x81);
                out.push(val.len() as u8);
            } else {
                out.push(0x82);
                out.push((val.len() >> 8) as u8);
                out.push((val.len() & 0xff) as u8);
            }
            out.extend_from_slice(val);
            out
        }
        let alg_id = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let dn = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[
                        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, b'l', b'o', b'c', b'a', b'l',
                        b'h', b'o', b's', b't',
                    ],
                ),
            ),
        );
        let mut validity = tlv(0x17, b"250101000000Z");
        validity.extend_from_slice(&tlv(0x17, b"350101000000Z"));
        let validity = tlv(0x30, &validity);
        let mut spki_body = alg_id.clone();
        let mut pk_bs = vec![0x00];
        pk_bs.extend_from_slice(pub_bytes);
        spki_body.extend_from_slice(&tlv(0x03, &pk_bs));
        let spki = tlv(0x30, &spki_body);
        let san = tlv(
            0xa3,
            &tlv(
                0x30,
                &tlv(
                    0x30,
                    &[
                        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b, 0x82, 0x09, b'l',
                        b'o', b'c', b'a', b'l', b'h', b'o', b's', b't',
                    ],
                ),
            ),
        );
        let mut tbs_body = tlv(0xa0, &tlv(0x02, &[0x02])); // v3
        tbs_body.extend_from_slice(&tlv(0x02, &[0x01])); // serial
        tbs_body.extend_from_slice(&alg_id);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&dn);
        tbs_body.extend_from_slice(&spki);
        tbs_body.extend_from_slice(&san);
        let tbs = tlv(0x30, &tbs_body);
        let sig = kp.sign(&tbs);
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(sig.as_ref());
        let mut cert_body = tbs;
        cert_body.extend_from_slice(&alg_id);
        cert_body.extend_from_slice(&tlv(0x03, &sig_bs));
        let cert_der = CertificateDer::from(tlv(0x30, &cert_body));
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
        );
        Ok((cert_der, key_der))
    }
}
