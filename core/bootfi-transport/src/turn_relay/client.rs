//! Pure-Rust RFC 5389 / 5766 / 8656 TURN client (`UDP`, `TCP`, and `TLS`/`turns://`).
//!
//! Security invariants:
//! - Uses `VpnService`-protected sockets (`protect(fd)` strictly before `bind()`/`connect()`).
//! - Long-term credential digest auth via `HMAC-SHA1` (`MESSAGE-INTEGRITY`) over
//!   `MD5(username:realm:password)` (pure-Rust RFC 1321 MD5 helper, zero extra crate).
//! - Rejects private/LAN peer addresses unless loopback in unit tests.

use crate::error::TransportError;
use crate::socket::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{TurnRelayConfig, TurnTransport};
use ring::hmac;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::stun_wire::*;

pub(super) struct TurnStreamReader {
    pub(super) half: tokio::io::ReadHalf<crate::wss_relay::BoxedAsyncStream>,
    pub(super) buf: bytes::BytesMut,
}

pub(super) enum TurnTransportIo {
    Udp {
        sock: UdpSocket,
        rx_buf: tokio::sync::Mutex<Vec<u8>>,
    },
    Stream {
        reader: tokio::sync::Mutex<TurnStreamReader>,
        writer: tokio::sync::Mutex<tokio::io::WriteHalf<crate::wss_relay::BoxedAsyncStream>>,
    },
}

impl TurnTransportIo {
    pub(super) fn from_udp(sock: UdpSocket) -> Self {
        Self::Udp {
            sock,
            rx_buf: tokio::sync::Mutex::new(vec![0u8; 65_535]),
        }
    }

    pub(super) fn from_stream(stream: crate::wss_relay::BoxedAsyncStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self::Stream {
            reader: tokio::sync::Mutex::new(TurnStreamReader {
                half: r,
                buf: bytes::BytesMut::with_capacity(4096),
            }),
            writer: tokio::sync::Mutex::new(w),
        }
    }
}

pub(super) async fn write_turn_stream_frame(
    stream: &mut tokio::io::WriteHalf<crate::wss_relay::BoxedAsyncStream>,
    raw: &[u8],
    timeout: Duration,
) -> Result<(), TransportError> {
    let pad = if !raw.is_empty() && (raw[0] & 0xC0) == 0x40 {
        (4 - (raw.len() % 4)) % 4
    } else {
        0
    };
    tokio::time::timeout(timeout, async {
        stream.write_all(raw).await?;
        if pad > 0 {
            const ZEROS: [u8; 4] = [0u8; 4];
            stream.write_all(&ZEROS[..pad]).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("TURN stream write timed out".to_string()))??;
    Ok(())
}

pub(super) fn try_decode_buffered_turn_frame(
    buf: &mut bytes::BytesMut,
) -> Result<Option<Vec<u8>>, TransportError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if (buf[0] & 0xC0) == 0x40 {
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let pad = (4 - (len % 4)) % 4;
        let total = 4 + len + pad;
        if buf.len() < total {
            return Ok(None);
        }
        let frame = buf.split_to(total);
        Ok(Some(frame[..4 + len].to_vec()))
    } else {
        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if msg_len > 65_515 {
            return Err(TransportError::Protocol(format!(
                "TURN STUN frame too large: {msg_len}"
            )));
        }
        let total = 20 + msg_len;
        if buf.len() < total {
            return Ok(None);
        }
        let frame = buf.split_to(total);
        Ok(Some(frame.to_vec()))
    }
}

/// Cancel-safe TURN stream frame reader backed by a persistent `BytesMut` buffer.
pub(super) async fn read_turn_stream_frame(
    reader: &mut TurnStreamReader,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(frame) = try_decode_buffered_turn_frame(&mut reader.buf)? {
                return Ok(frame);
            }
            let n = reader.half.read_buf(&mut reader.buf).await?;
            if n == 0 {
                return Err(TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "TURN stream closed unexpectedly",
                )));
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout("TURN stream read timed out".to_string()))?
}

impl TurnTransportIo {
    pub(super) async fn send_frame(
        &self,
        raw: &[u8],
        timeout: Duration,
    ) -> Result<(), TransportError> {
        match self {
            Self::Udp { sock, .. } => {
                sock.send(raw).await?;
                Ok(())
            }
            Self::Stream { writer, .. } => {
                let mut guard = writer.lock().await;
                write_turn_stream_frame(&mut guard, raw, timeout).await
            }
        }
    }

    pub(super) async fn recv_frame(&self, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Udp { sock, rx_buf } => {
                let mut buf = rx_buf.lock().await;
                let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
                    .await
                    .map_err(|_| TransportError::Timeout("TURN recv timed out".to_string()))??;
                Ok(buf[..n].to_vec())
            }
            Self::Stream { reader, .. } => {
                let mut guard = reader.lock().await;
                read_turn_stream_frame(&mut guard, timeout).await
            }
        }
    }
}

/// Active TURN relay allocation bound to a peer via `ChannelBind` (UDP, TCP, or TLS).
pub struct TurnUdpAllocation {
    io: TurnTransportIo,
    pub relayed_addr: SocketAddr,
    channel: u16,
    username: String,
    realm: String,
    nonce: String,
    key: [u8; 16],
    pending_channel_data: tokio::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
}

impl TurnUdpAllocation {
    pub async fn send_channel(&self, payload: &[u8]) -> Result<(), TransportError> {
        let max_len = match &self.io {
            TurnTransportIo::Udp { .. } => 65_503,
            TurnTransportIo::Stream { .. } => 65_535,
        };
        if payload.len() > max_len {
            return Err(TransportError::MtuExceeded {
                size: payload.len(),
                mtu: max_len as u16,
            });
        }
        let frame = encode_channel_data(self.channel, payload);
        self.io.send_frame(&frame, Duration::from_secs(10)).await
    }

    pub async fn recv_channel(&self, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        if let Some(buffered) = self.pending_channel_data.lock().await.pop_front() {
            return Ok(buffered);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(TransportError::Timeout(
                    "TURN recv_channel timed out".into(),
                ));
            }
            let buf = self.io.recv_frame(rem).await?;
            // Skip interleaved STUN indications/responses (top 2 bits == 00).
            if buf.first().is_some_and(|b| (b & 0xc0) == 0) {
                continue;
            }
            let (ch, payload) = decode_channel_data(&buf).ok_or_else(|| {
                TransportError::Protocol("TURN unexpected non-ChannelData".into())
            })?;
            if ch != self.channel {
                continue;
            }
            return Ok(payload.to_vec());
        }
    }

    pub async fn refresh(
        &self,
        lifetime_secs: u32,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let tx = random_tx_id();
        let mut attrs = vec![(ATTR_LIFETIME, lifetime_secs.to_be_bytes().to_vec())];
        let check_key = if !self.realm.is_empty() {
            attrs.push((ATTR_USERNAME, self.username.as_bytes().to_vec()));
            attrs.push((ATTR_REALM, self.realm.as_bytes().to_vec()));
            attrs.push((ATTR_NONCE, self.nonce.as_bytes().to_vec()));
            Some(&self.key)
        } else {
            None
        };
        let msg = build_stun_message(MSG_REFRESH_REQ, &tx, &attrs, check_key);
        let deadline = Instant::now() + timeout;
        self.io.send_frame(&msg, timeout).await?;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(TransportError::Timeout("TURN refresh timed out".into()));
            }
            let buf = self.io.recv_frame(rem).await?;
            // Buffer interleaved ChannelData frames instead of dropping live packets during Refresh.
            if buf.first().is_some_and(|b| (b & 0xc0) == 0x40) {
                if let Some((ch, payload)) = decode_channel_data(&buf) {
                    if ch == self.channel {
                        let mut q = self.pending_channel_data.lock().await;
                        if q.len() >= 64 {
                            q.pop_front();
                        }
                        q.push_back(payload.to_vec());
                    }
                }
                continue;
            }
            let _ = verify_stun_reply(&buf, &tx, 0x0104, check_key)?;
            return Ok(());
        }
    }
}

pub(super) async fn resolve_turn_addr(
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
            TransportError::Protocol("TURN host resolved to no usable address".to_string())
        })
}

pub(super) fn verify_stun_reply(
    raw: &[u8],
    expected_tx: &[u8; 12],
    expected_type: u16,
    integrity_key: Option<&[u8; 16]>,
) -> Result<StunMessage, TransportError> {
    let msg = parse_stun_message(raw)
        .ok_or_else(|| TransportError::Protocol("TURN invalid STUN reply".to_string()))?;
    if msg.tx_id != *expected_tx {
        return Err(TransportError::Protocol(
            "TURN STUN transaction ID mismatch".to_string(),
        ));
    }
    if msg.msg_type != expected_type {
        return Err(TransportError::Protocol(format!(
            "TURN unexpected STUN type 0x{:04x} (code {:?})",
            msg.msg_type, msg.error_code
        )));
    }
    if let Some(key_bytes) = integrity_key {
        let msg_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        let end = 20 + msg_len;
        let mut pos = 20usize;
        let mut verified = false;
        while pos + 4 <= end {
            let atype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let alen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
            let val_start = pos + 4;
            if val_start + alen > end {
                break;
            }
            if atype == ATTR_MESSAGE_INTEGRITY && alen == 20 {
                let mut prefix = raw[..pos].to_vec();
                let mi_len = (pos - 20 + 24) as u16;
                prefix[2..4].copy_from_slice(&mi_len.to_be_bytes());
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_bytes);
                if hmac::verify(&key, &prefix, &raw[val_start..val_start + 20]).is_ok() {
                    verified = true;
                }
                break;
            }
            let pad = (4 - (alen % 4)) % 4;
            pos = val_start + alen + pad;
        }
        if !verified {
            return Err(TransportError::Auth(
                "TURN STUN MESSAGE-INTEGRITY verification failed".to_string(),
            ));
        }
    }
    Ok(msg)
}

/// Performs RFC 5766 UDP `Allocate` (with 401 digest challenge), `CreatePermission`, and
/// `ChannelBind` against a TURN server over a `VpnService`-protected socket.
pub async fn allocate_turn_udp(
    cfg: &TurnRelayConfig,
    password: &str,
    peer_addr: SocketAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TurnUdpAllocation, TransportError> {
    allocate_turn_with_tls(
        cfg,
        password,
        peer_addr,
        &TlsClientProfile::default(),
        timeout,
        protector,
    )
    .await
}

/// Performs RFC 5766/8656 `Allocate` (with 401 digest challenge), `CreatePermission`, and
/// `ChannelBind` against a TURN server over `UDP`, `TCP`, or `TLS` using protected sockets.
pub async fn allocate_turn_with_tls(
    cfg: &TurnRelayConfig,
    password: &str,
    peer_addr: SocketAddr,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<TurnUdpAllocation, TransportError> {
    if bootfi_model::is_private_or_lan_ip(peer_addr.ip()) {
        return Err(TransportError::InvalidConfig(
            "TURN peer_addr must not be private/LAN".to_string(),
        ));
    }
    let server = resolve_turn_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let io = match cfg.transport {
        TurnTransport::Udp => {
            let bind_sa: SocketAddr = if server.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let sock = bind_udp_protected(bind_sa, protector)?;
            sock.connect(server).await?;
            TurnTransportIo::from_udp(sock)
        }
        TurnTransport::Tcp => {
            let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            TurnTransportIo::from_stream(Box::new(tcp))
        }
        TurnTransport::Tls => {
            let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            let sni = if cfg.sni.trim().is_empty() {
                cfg.host.trim()
            } else {
                cfg.sni.trim()
            };
            let tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
            TurnTransportIo::from_stream(Box::new(tls))
        }
    };

    // Step 1: Unauthenticated Allocate to obtain 401 realm/nonce.
    let tx1 = random_tx_id();
    let req1 = build_stun_message(
        MSG_ALLOCATE_REQ,
        &tx1,
        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])], // UDP = 17
        None,
    );
    io.send_frame(&req1, timeout).await?;
    let b1 = io.recv_frame(timeout).await?;
    let m1 = parse_stun_message(&b1)
        .ok_or_else(|| TransportError::Protocol("TURN invalid Allocate response".to_string()))?;
    if m1.tx_id != tx1 {
        return Err(TransportError::Protocol(
            "TURN Allocate challenge transaction ID mismatch".to_string(),
        ));
    }

    let (realm, nonce, relayed_addr) =
        if m1.msg_type == MSG_ALLOCATE_ERR && m1.error_code == Some(401) {
            let realm = m1
                .realm
                .ok_or_else(|| TransportError::Auth("TURN 401 missing realm".to_string()))?;
            let nonce = m1
                .nonce
                .ok_or_else(|| TransportError::Auth("TURN 401 missing nonce".to_string()))?;
            let key = md5_turn_long_term_key(&cfg.username, &realm, password);
            let tx2 = random_tx_id();
            let attrs2 = vec![
                (ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0]),
                (ATTR_USERNAME, cfg.username.as_bytes().to_vec()),
                (ATTR_REALM, realm.as_bytes().to_vec()),
                (ATTR_NONCE, nonce.as_bytes().to_vec()),
            ];
            let req2 = build_stun_message(MSG_ALLOCATE_REQ, &tx2, &attrs2, Some(&key));
            io.send_frame(&req2, timeout).await?;
            let b2 = io.recv_frame(timeout).await?;
            let m2 = verify_stun_reply(&b2, &tx2, MSG_ALLOCATE_OK, Some(&key))?;
            (realm, nonce, m2.relayed_addr)
        } else if m1.msg_type == MSG_ALLOCATE_OK {
            (String::new(), String::new(), m1.relayed_addr)
        } else {
            return Err(TransportError::Auth(format!(
                "TURN Allocate failed (code {:?})",
                m1.error_code
            )));
        };

    let relayed_addr = relayed_addr.ok_or_else(|| {
        TransportError::Protocol("TURN Allocate missing XOR-RELAYED-ADDRESS".into())
    })?;
    let key = md5_turn_long_term_key(&cfg.username, &realm, password);
    let check_key = (!realm.is_empty()).then_some(&key);

    // Step 2: CreatePermission.
    let tx_p = random_tx_id();
    let mut perm_attrs = vec![(ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, &tx_p))];
    if check_key.is_some() {
        perm_attrs.push((ATTR_USERNAME, cfg.username.as_bytes().to_vec()));
        perm_attrs.push((ATTR_REALM, realm.as_bytes().to_vec()));
        perm_attrs.push((ATTR_NONCE, nonce.as_bytes().to_vec()));
    }
    let perm_msg = build_stun_message(MSG_CREATE_PERM_REQ, &tx_p, &perm_attrs, check_key);
    io.send_frame(&perm_msg, timeout).await?;
    let bp = io.recv_frame(timeout).await?;
    let _ = verify_stun_reply(&bp, &tx_p, 0x0108, check_key)?;

    // Step 3: ChannelBind.
    let tx_c = random_tx_id();
    let ch_val = [
        (DEFAULT_TURN_CHANNEL >> 8) as u8,
        DEFAULT_TURN_CHANNEL as u8,
        0,
        0,
    ];
    let mut cb_attrs = vec![
        (ATTR_CHANNEL_NUMBER, ch_val.to_vec()),
        (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, &tx_c)),
    ];
    if check_key.is_some() {
        cb_attrs.push((ATTR_USERNAME, cfg.username.as_bytes().to_vec()));
        cb_attrs.push((ATTR_REALM, realm.as_bytes().to_vec()));
        cb_attrs.push((ATTR_NONCE, nonce.as_bytes().to_vec()));
    }
    let cb_msg = build_stun_message(MSG_CHANNEL_BIND_REQ, &tx_c, &cb_attrs, check_key);
    io.send_frame(&cb_msg, timeout).await?;
    let bc = io.recv_frame(timeout).await?;
    let _ = verify_stun_reply(&bc, &tx_c, 0x0109, check_key)?;

    Ok(TurnUdpAllocation {
        io,
        relayed_addr,
        channel: DEFAULT_TURN_CHANNEL,
        username: cfg.username.clone(),
        realm,
        nonce,
        key,
        pending_channel_data: tokio::sync::Mutex::new(std::collections::VecDeque::new()),
    })
}

/// Probes a TURN relay over its configured transport (`UDP`, `TCP`, or `TLS`), verifying
/// long-term digest authentication when challenged with `401`.
pub async fn probe_turn_relay(
    cfg: &TurnRelayConfig,
    password: &str,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let server = resolve_turn_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout, protector).await?;
    let io = match cfg.transport {
        TurnTransport::Udp => {
            let bind_sa: SocketAddr = if server.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let sock = bind_udp_protected(bind_sa, protector)?;
            sock.connect(server).await?;
            TurnTransportIo::from_udp(sock)
        }
        TurnTransport::Tcp => {
            let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            TurnTransportIo::from_stream(Box::new(tcp))
        }
        TurnTransport::Tls => {
            let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            let sni = if cfg.sni.trim().is_empty() {
                cfg.host.trim()
            } else {
                cfg.sni.trim()
            };
            let tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
            TurnTransportIo::from_stream(Box::new(tls))
        }
    };
    let tx = random_tx_id();
    let req = build_stun_message(
        MSG_ALLOCATE_REQ,
        &tx,
        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
        None,
    );
    io.send_frame(&req, timeout).await?;
    let resp = io.recv_frame(timeout).await?;
    let msg = parse_stun_message(&resp)
        .ok_or_else(|| TransportError::Protocol("TURN probe invalid STUN reply".to_string()))?;
    if msg.tx_id != tx {
        return Err(TransportError::Protocol(
            "TURN probe transaction ID mismatch".to_string(),
        ));
    }
    if msg.msg_type == MSG_ALLOCATE_ERR && msg.error_code == Some(401) {
        let realm = msg
            .realm
            .ok_or_else(|| TransportError::Auth("TURN probe 401 missing realm".to_string()))?;
        let nonce = msg
            .nonce
            .ok_or_else(|| TransportError::Auth("TURN probe 401 missing nonce".to_string()))?;
        let key = md5_turn_long_term_key(&cfg.username, &realm, password);
        let tx2 = random_tx_id();
        let attrs2 = vec![
            (ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0]),
            (ATTR_USERNAME, cfg.username.as_bytes().to_vec()),
            (ATTR_REALM, realm.as_bytes().to_vec()),
            (ATTR_NONCE, nonce.as_bytes().to_vec()),
        ];
        let req2 = build_stun_message(MSG_ALLOCATE_REQ, &tx2, &attrs2, Some(&key));
        io.send_frame(&req2, timeout).await?;
        let resp2 = io.recv_frame(timeout).await?;
        let _ = verify_stun_reply(&resp2, &tx2, MSG_ALLOCATE_OK, Some(&key))?;
        let tx_r = random_tx_id();
        let rel_attrs = vec![
            (ATTR_LIFETIME, 0u32.to_be_bytes().to_vec()),
            (ATTR_USERNAME, cfg.username.as_bytes().to_vec()),
            (ATTR_REALM, realm.as_bytes().to_vec()),
            (ATTR_NONCE, nonce.as_bytes().to_vec()),
        ];
        let rel_msg = build_stun_message(MSG_REFRESH_REQ, &tx_r, &rel_attrs, Some(&key));
        let _ = io.send_frame(&rel_msg, Duration::from_millis(500)).await;
    } else if msg.msg_type != MSG_ALLOCATE_OK {
        return Err(TransportError::Auth(format!(
            "TURN probe failed (type 0x{:04x}, code {:?})",
            msg.msg_type, msg.error_code
        )));
    }
    Ok(started.elapsed().as_millis() as u32)
}
