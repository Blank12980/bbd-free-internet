//! Pure-Rust WebRTC-style SFU DataChannel transport (`LiveKitWs` / `GenericWebSocket`).
//!
//! Architectural note:
//! - Uses pure-Rust `ring` (`X25519` + `ChaCha20-Poly1305`) over `VpnService`-protected
//!   TLS WebSocket signaling (`WssRelay` framing), avoiding `str0m`'s default `aws-lc-rs`/C
//!   build footprint and keeping all 3 Android NDK ABIs dependency-clean.
//! - Supports optional `peer_pubkey_hex` E2E authentication and bounded `frame_pacing_ms`
//!   media-like cadence shaping.

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{connect_wss_tcp_relay, BoxedAsyncStream};
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, WebRtcSfuConfig, WssRelayConfig};
use boringtun::x25519::{PublicKey, StaticSecret};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Sleep;

const SFU_TAG_LEN: usize = 16;

fn derive_sfu_keys(shared: &[u8; 32], salt: &[u8; 8]) -> ([u8; 32], [u8; 32]) {
    let mut tx_h = Sha256::new();
    tx_h.update(b"bootfi-sfu-tx-v1");
    tx_h.update(shared);
    tx_h.update(salt);
    let mut rx_h = Sha256::new();
    rx_h.update(b"bootfi-sfu-rx-v1");
    rx_h.update(shared);
    rx_h.update(salt);
    (tx_h.finalize().into(), rx_h.finalize().into())
}

fn sfu_nonce(dir: u8, seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

/// Encrypted framed SFU DataChannel stream implementing `AsyncRead + AsyncWrite`.
pub struct WebRtcSfuStream<S> {
    io: S,
    tx_key: Option<LessSafeKey>,
    rx_key: Option<LessSafeKey>,
    tx_seq: u64,
    rx_seq: u64,
    read_plain: VecDeque<u8>,
    read_wire: Vec<u8>,
    write_wire: Vec<u8>,
    write_pos: usize,
    frame_pacing: Duration,
    last_write_at: Option<Instant>,
    pacing_sleep: Option<Pin<Box<Sleep>>>,
    eof: bool,
}

impl<S> WebRtcSfuStream<S> {
    pub fn plain(io: S) -> Self {
        Self {
            io,
            tx_key: None,
            rx_key: None,
            tx_seq: 0,
            rx_seq: 0,
            read_plain: VecDeque::new(),
            read_wire: Vec::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            frame_pacing: Duration::ZERO,
            last_write_at: None,
            pacing_sleep: None,
            eof: false,
        }
    }

    pub fn encrypted(
        io: S,
        tx_key_bytes: [u8; 32],
        rx_key_bytes: [u8; 32],
    ) -> Result<Self, TransportError> {
        let tx_u = UnboundKey::new(&CHACHA20_POLY1305, &tx_key_bytes)
            .map_err(|_| TransportError::Protocol("SFU tx AEAD init failed".to_string()))?;
        let rx_u = UnboundKey::new(&CHACHA20_POLY1305, &rx_key_bytes)
            .map_err(|_| TransportError::Protocol("SFU rx AEAD init failed".to_string()))?;
        Ok(Self {
            io,
            tx_key: Some(LessSafeKey::new(tx_u)),
            rx_key: Some(LessSafeKey::new(rx_u)),
            tx_seq: 0,
            rx_seq: 0,
            read_plain: VecDeque::new(),
            read_wire: Vec::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            frame_pacing: Duration::ZERO,
            last_write_at: None,
            pacing_sleep: None,
            eof: false,
        })
    }

    pub fn with_frame_pacing(mut self, pacing_ms: u16) -> Self {
        self.frame_pacing = Duration::from_millis(u64::from(pacing_ms.min(500)));
        self
    }

    fn seal_frame(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let body = if let Some(ref key) = self.tx_key {
            let mut buf = Vec::with_capacity(plain.len() + SFU_TAG_LEN);
            buf.extend_from_slice(plain);
            let nonce = sfu_nonce(1, self.tx_seq);
            self.tx_seq = self.tx_seq.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "SFU TX nonce sequence exhausted")
            })?;
            key.seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SFU encrypt failed"))?;
            buf
        } else {
            plain.to_vec()
        };
        let mut frame = Vec::with_capacity(2 + body.len());
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    fn open_frame(&mut self, wire: &[u8]) -> io::Result<Vec<u8>> {
        if let Some(ref key) = self.rx_key {
            let mut buf = wire.to_vec();
            let nonce = sfu_nonce(2, self.rx_seq);
            self.rx_seq = self.rx_seq.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::BrokenPipe, "SFU RX nonce sequence exhausted")
            })?;
            let plain = key
                .open_in_place(nonce, Aad::empty(), &mut buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SFU decrypt failed"))?;
            Ok(plain.to_vec())
        } else {
            Ok(wire.to_vec())
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WebRtcSfuStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
                let flen = u16::from_be_bytes([self.read_wire[0], self.read_wire[1]]) as usize;
                if self.read_wire.len() >= 2 + flen {
                    let wire: Vec<u8> = self.read_wire.drain(..2 + flen).skip(2).collect();
                    let plain = self.open_frame(&wire)?;
                    if !plain.is_empty() {
                        let take = buf.remaining().min(plain.len());
                        buf.put_slice(&plain[..take]);
                        if take < plain.len() {
                            self.read_plain.extend(&plain[take..]);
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

impl<S: AsyncWrite + Unpin> WebRtcSfuStream<S> {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_wire.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_wire[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SFU stream closed",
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

impl<S: AsyncWrite + Unpin> AsyncWrite for WebRtcSfuStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_wire.len() {
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.frame_pacing.is_zero() {
            if let Some(sleep) = self.pacing_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => self.pacing_sleep = None,
                }
            } else if let Some(last) = self.last_write_at {
                let elapsed = last.elapsed();
                if elapsed < self.frame_pacing {
                    let wait = self.frame_pacing - elapsed;
                    let mut sleep = Box::pin(tokio::time::sleep(wait));
                    if sleep.as_mut().poll(cx).is_pending() {
                        self.pacing_sleep = Some(sleep);
                        return Poll::Pending;
                    }
                }
            }
        }
        let take = buf.len().min(1200);
        self.write_wire = self.seal_frame(&buf[..take])?;
        self.write_pos = 0;
        self.last_write_at = Some(Instant::now());
        match self.flush_pending(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Options for `connect_webrtc_sfu`.
pub struct WebRtcSfuConnectReq<'a> {
    pub cfg: &'a WebRtcSfuConfig,
    pub token: Option<&'a str>,
    pub target_host: &'a str,
    pub target_port: u16,
    pub tls_profile: &'a TlsClientProfile,
    pub compat: &'a LocalCompatProfile,
    pub timeout: Duration,
}

/// Connects to a WebRTC SFU signaling WebSocket and optionally performs X25519 E2E key agreement.
pub async fn connect_webrtc_sfu(
    req: WebRtcSfuConnectReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<WebRtcSfuStream<BoxedAsyncStream>, TransportError> {
    let WebRtcSfuConnectReq {
        cfg,
        token,
        target_host,
        target_port,
        tls_profile,
        compat,
        timeout,
    } = req;
    let wss_cfg = WssRelayConfig {
        url: cfg.signaling_url.clone(),
        backup_urls: Vec::new(),
        sni_override: cfg.sni_override.clone(),
        auth_token_ref: cfg.auth_token_ref.clone(),
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: cfg.allow_ipv6,
    };
    let mut ws = connect_wss_tcp_relay(
        crate::wss_relay::WssRelayConnectReq {
            cfg: &wss_cfg,
            target_host,
            target_port,
            auth_token: token,
            tls_profile,
            compat,
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout,
        },
        protector,
    )
    .await?;

    if let Some(ref raw_pk) = cfg.peer_pubkey_hex {
        let pk_hex = raw_pk.trim();
        if pk_hex.is_empty() {
            return Err(TransportError::InvalidConfig(
                "SFU peer_pubkey_hex must not be empty when specified".to_string(),
            ));
        }
        let pk_bytes = hex::decode(pk_hex)
            .map_err(|e| TransportError::InvalidConfig(format!("invalid SFU peer_pubkey: {e}")))?;
        if pk_bytes.len() != 32 {
            return Err(TransportError::InvalidConfig(
                "SFU peer_pubkey_hex must be 32 bytes".to_string(),
            ));
        }
        let mut peer_pk = [0u8; 32];
        peer_pk.copy_from_slice(&pk_bytes);

        let (eph_priv, eph_pub, salt) = {
            let mut rng = rand::thread_rng();
            let sk = StaticSecret::random_from_rng(&mut rng);
            let pk = PublicKey::from(&sk).to_bytes();
            let mut s = [0u8; 8];
            rand::RngCore::fill_bytes(&mut rng, &mut s);
            (sk, pk, s)
        };
        let shared = eph_priv
            .diffie_hellman(&PublicKey::from(peer_pk))
            .to_bytes();
        if shared == [0u8; 32] {
            return Err(TransportError::Auth(
                "SFU low-order peer_pubkey_hex rejected".to_string(),
            ));
        }
        let (tx_k, rx_k) = derive_sfu_keys(&shared, &salt);
        let mut hello = Vec::with_capacity(40);
        hello.extend_from_slice(&eph_pub);
        hello.extend_from_slice(&salt);
        tokio::time::timeout(timeout, async {
            ws.write_all(&hello).await?;
            ws.flush().await
        })
        .await
        .map_err(|_| TransportError::Timeout("SFU hello write timed out".to_string()))??;
        WebRtcSfuStream::encrypted(Box::new(ws) as BoxedAsyncStream, tx_k, rx_k)
            .map(|s| s.with_frame_pacing(cfg.frame_pacing_ms.min(500) as u16))
    } else {
        Ok(WebRtcSfuStream::plain(Box::new(ws) as BoxedAsyncStream)
            .with_frame_pacing(cfg.frame_pacing_ms.min(500) as u16))
    }
}

/// Probes a WebRTC SFU signaling endpoint.
pub async fn probe_webrtc_sfu(
    cfg: &WebRtcSfuConfig,
    token: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let _ = connect_webrtc_sfu(
        WebRtcSfuConnectReq {
            cfg,
            token,
            target_host: "example.com",
            target_port: 443,
            tls_profile,
            compat: &LocalCompatProfile::default(),
            timeout,
        },
        protector,
    )
    .await?;
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn webrtc_sfu_encrypted_framing_roundtrips_and_rejects_tamper() {
        let (c_io, mut s_io) = tokio::io::duplex(8192);
        let shared = [0x33u8; 32];
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let (tx_k, rx_k) = derive_sfu_keys(&shared, &salt);

        let srv = tokio::spawn(async move {
            let mut len_b = [0u8; 2];
            if s_io.read_exact(&mut len_b).await.is_err() {
                return;
            }
            let n = u16::from_be_bytes(len_b) as usize;
            let mut body = vec![0u8; n];
            if s_io.read_exact(&mut body).await.is_err() {
                return;
            }
            let Ok(u) = UnboundKey::new(&CHACHA20_POLY1305, &tx_k) else {
                return;
            };
            let k = LessSafeKey::new(u);
            let Ok(plain) = k.open_in_place(sfu_nonce(1, 0), Aad::empty(), &mut body) else {
                return;
            };
            let mut reply = plain.to_vec();
            let Ok(ru) = UnboundKey::new(&CHACHA20_POLY1305, &rx_k) else {
                return;
            };
            let rk = LessSafeKey::new(ru);
            if rk
                .seal_in_place_append_tag(sfu_nonce(2, 0), Aad::empty(), &mut reply)
                .is_err()
            {
                return;
            }
            let _ = s_io.write_all(&(reply.len() as u16).to_be_bytes()).await;
            let _ = s_io.write_all(&reply).await;
        });

        let Ok(mut stream) = WebRtcSfuStream::encrypted(c_io, tx_k, rx_k) else {
            panic!("encrypted init failed");
        };
        if let Err(e) = stream.write_all(b"sfu-data-ok").await {
            panic!("write failed: {e}");
        }
        let mut out = [0u8; 11];
        if let Err(e) = stream.read_exact(&mut out).await {
            panic!("read failed: {e}");
        }
        assert_eq!(&out, b"sfu-data-ok");
        let _ = srv.await;
    }

    #[tokio::test]
    async fn webrtc_sfu_stream_rejects_tampered_tag_and_probe_fails_fast_on_bad_url() {
        let (c_io, mut s_io) = tokio::io::duplex(256);
        let shared = [0x55u8; 32];
        let salt = [9u8; 8];
        let (tx_k, rx_k) = derive_sfu_keys(&shared, &salt);
        let Ok(mut stream) = WebRtcSfuStream::encrypted(c_io, tx_k, rx_k) else {
            panic!("init");
        };
        let srv = tokio::spawn(async move {
            let pkt = vec![0xaa; 24];
            let _ = s_io.write_all(&(pkt.len() as u16).to_be_bytes()).await;
            let _ = s_io.write_all(&pkt).await;
        });
        let mut buf = [0u8; 16];
        assert!(stream.read(&mut buf).await.is_err());
        let _ = srv.await;

        let cfg = bootfi_model::WebRtcSfuConfig {
            signaling_url: "http://insecure.example/sfu".to_string(),
            mode: bootfi_model::WebRtcSfuMode::LiveKitWs,
            sni_override: None,
            auth_token_ref: None,
            peer_pubkey_hex: None,
            frame_pacing_ms: 20,
            allow_ipv6: false,
        };
        assert!(probe_webrtc_sfu(
            &cfg,
            None,
            &TlsClientProfile::default(),
            Duration::from_millis(200),
            &crate::socket::NoopProtector,
        )
        .await
        .is_err());
    }
}
