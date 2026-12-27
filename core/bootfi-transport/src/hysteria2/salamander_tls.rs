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
use crate::tls::TlsClientProfile;
use blake2::{Blake2b, Digest};
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use rand::RngCore;
use ring::digest::{digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

pub(super) type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

pub(super) const HY2_TCP_REQ_ID: u64 = 0x401;
pub(super) const HY2_AUTH_STATUS: u16 = 233;
pub(super) const MAX_HY2_PAD: usize = 64;
pub(super) const MAX_HY2_HEADER_BYTES: usize = 4096;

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

pub(super) const HOP_INTERVAL: Duration = Duration::from_secs(20);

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
pub(super) fn disable_udp_gro_fd(fd: std::os::unix::io::RawFd) {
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

    pub(super) fn current_hop_addr(&self, dest: SocketAddr) -> SocketAddr {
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
pub(super) struct PinnedSha256Verifier {
    pub(super) pin: [u8; 32],
    pub(super) provider: Arc<rustls::crypto::CryptoProvider>,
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
pub(super) struct AcceptAnyCertVerifier {
    pub(super) provider: Arc<rustls::crypto::CryptoProvider>,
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
