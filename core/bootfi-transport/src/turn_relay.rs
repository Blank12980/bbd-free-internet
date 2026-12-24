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
use rand::RngCore;
use ring::hmac;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const MSG_ALLOCATE_REQ: u16 = 0x0003;
const MSG_ALLOCATE_OK: u16 = 0x0103;
const MSG_ALLOCATE_ERR: u16 = 0x0113;
const MSG_REFRESH_REQ: u16 = 0x0004;
const MSG_CREATE_PERM_REQ: u16 = 0x0008;
const MSG_CHANNEL_BIND_REQ: u16 = 0x0009;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;

const DEFAULT_TURN_CHANNEL: u16 = 0x4000;

/// Minimal RFC 1321 MD5 used exclusively for RFC 5389/5766 TURN long-term credential key
/// (`MD5(username ":" realm ":" password)`). Never used for integrity or signatures directly.
pub(crate) fn md5_turn_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let input = format!("{username}:{realm}:{password}");
    md5_digest(input.as_bytes())
}

fn md5_digest(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn push_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, pad));
}

fn encode_xor_addr(addr: SocketAddr, tx_id: &[u8; 12]) -> Vec<u8> {
    let port_x = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match addr.ip() {
        IpAddr::V4(v4) => {
            let mut out = vec![0x00, 0x01];
            out.extend_from_slice(&port_x.to_be_bytes());
            let ip_x = u32::from_be_bytes(v4.octets()) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&ip_x.to_be_bytes());
            out
        }
        IpAddr::V6(v6) => {
            let mut out = vec![0x00, 0x02];
            out.extend_from_slice(&port_x.to_be_bytes());
            let mut key = [0u8; 16];
            key[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            key[4..16].copy_from_slice(tx_id);
            for (i, b) in v6.octets().iter().enumerate() {
                out.push(b ^ key[i]);
            }
            out
        }
    }
}

fn decode_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match val[1] {
        0x01 if val.len() >= 8 => {
            let ip_x = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_x)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut key = [0u8; 16];
            key[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            key[4..16].copy_from_slice(tx_id);
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = val[4 + i] ^ key[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

/// Builds a STUN/TURN message, optionally appending RFC 5389 `MESSAGE-INTEGRITY` (HMAC-SHA1).
pub fn build_stun_message(
    msg_type: u16,
    tx_id: &[u8; 12],
    attrs: &[(u16, Vec<u8>)],
    integrity_key: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, v) in attrs {
        push_attr(&mut body, *t, v);
    }
    let mut msg = Vec::with_capacity(20 + body.len() + 24);
    msg.extend_from_slice(&msg_type.to_be_bytes());
    msg.extend_from_slice(&(body.len() as u16).to_be_bytes());
    msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(tx_id);
    msg.extend_from_slice(&body);

    if let Some(key_bytes) = integrity_key {
        let len_with_mi = u16::try_from(body.len() + 24).unwrap_or(u16::MAX);
        msg[2..4].copy_from_slice(&len_with_mi.to_be_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_bytes);
        let tag = hmac::sign(&key, &msg);
        push_attr(&mut msg, ATTR_MESSAGE_INTEGRITY, tag.as_ref());
    }
    msg
}

/// Parsed STUN/TURN response.
#[derive(Debug, Clone)]
pub struct StunMessage {
    pub msg_type: u16,
    pub tx_id: [u8; 12],
    pub error_code: Option<u16>,
    pub realm: Option<String>,
    pub nonce: Option<String>,
    pub relayed_addr: Option<SocketAddr>,
}

/// Parses a raw STUN/TURN message header and selected attributes.
pub fn parse_stun_message(raw: &[u8]) -> Option<StunMessage> {
    if raw.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if cookie != STUN_MAGIC_COOKIE || 20 + msg_len > raw.len() {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&raw[8..20]);

    let mut error_code = None;
    let mut realm = None;
    let mut nonce = None;
    let mut relayed_addr = None;
    let mut pos = 20usize;
    let end = 20 + msg_len;
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let alen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos += 4;
        if pos + alen > end {
            break;
        }
        let val = &raw[pos..pos + alen];
        let pad = (4 - (alen % 4)) % 4;
        pos += alen + pad;
        match atype {
            ATTR_MESSAGE_INTEGRITY => {
                // RFC 5389/8489: ignore attributes appearing after MESSAGE-INTEGRITY.
                break;
            }
            ATTR_ERROR_CODE if val.len() >= 4 => {
                error_code = Some(u16::from(val[2] & 0x07) * 100 + u16::from(val[3]));
            }
            ATTR_REALM => {
                if val.len() <= 763 {
                    realm = Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            ATTR_NONCE => {
                if val.len() <= 763 {
                    nonce = Some(String::from_utf8_lossy(val).into_owned());
                }
            }
            ATTR_XOR_RELAYED_ADDRESS => {
                relayed_addr = decode_xor_addr(val, &tx_id);
            }
            _ => {}
        }
    }
    Some(StunMessage {
        msg_type,
        tx_id,
        error_code,
        realm,
        nonce,
        relayed_addr,
    })
}

/// Encodes an RFC 5766 ChannelData frame (`channel(u16 BE) || len(u16 BE) || payload`).
pub fn encode_channel_data(channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes an RFC 5766 ChannelData frame.
pub fn decode_channel_data(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < 4 {
        return None;
    }
    let ch = u16::from_be_bytes([raw[0], raw[1]]);
    let len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if !(0x4000..=0x7FFF).contains(&ch) || 4 + len > raw.len() {
        return None;
    }
    Some((ch, &raw[4..4 + len]))
}

fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx);
    tx
}

enum TurnTransportIo {
    Udp(UdpSocket),
    Stream {
        reader: tokio::sync::Mutex<tokio::io::ReadHalf<crate::wss_relay::BoxedAsyncStream>>,
        writer: tokio::sync::Mutex<tokio::io::WriteHalf<crate::wss_relay::BoxedAsyncStream>>,
    },
}

impl TurnTransportIo {
    fn from_stream(stream: crate::wss_relay::BoxedAsyncStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self::Stream {
            reader: tokio::sync::Mutex::new(r),
            writer: tokio::sync::Mutex::new(w),
        }
    }
}

async fn write_turn_stream_frame(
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

async fn read_turn_stream_frame(
    stream: &mut tokio::io::ReadHalf<crate::wss_relay::BoxedAsyncStream>,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    tokio::time::timeout(timeout, async {
        let mut hdr4 = [0u8; 4];
        stream.read_exact(&mut hdr4).await?;
        if (hdr4[0] & 0xC0) == 0x40 {
            let len = u16::from_be_bytes([hdr4[2], hdr4[3]]) as usize;
            let pad = (4 - (len % 4)) % 4;
            let mut out = vec![0u8; 4 + len];
            out[..4].copy_from_slice(&hdr4);
            stream.read_exact(&mut out[4..]).await?;
            if pad > 0 {
                let mut discard = [0u8; 4];
                stream.read_exact(&mut discard[..pad]).await?;
            }
            Ok(out)
        } else {
            let msg_len = u16::from_be_bytes([hdr4[2], hdr4[3]]) as usize;
            if msg_len > 65_515 {
                return Err(TransportError::Protocol(format!(
                    "TURN STUN frame too large: {msg_len}"
                )));
            }
            let mut out = vec![0u8; 20 + msg_len];
            out[..4].copy_from_slice(&hdr4);
            stream.read_exact(&mut out[4..20]).await?;
            if msg_len > 0 {
                stream.read_exact(&mut out[20..]).await?;
            }
            Ok(out)
        }
    })
    .await
    .map_err(|_| TransportError::Timeout("TURN stream read timed out".to_string()))?
}

impl TurnTransportIo {
    async fn send_frame(&self, raw: &[u8], timeout: Duration) -> Result<(), TransportError> {
        match self {
            Self::Udp(sock) => {
                sock.send(raw).await?;
                Ok(())
            }
            Self::Stream { writer, .. } => {
                let mut guard = writer.lock().await;
                write_turn_stream_frame(&mut guard, raw, timeout).await
            }
        }
    }

    async fn recv_frame(&self, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::Udp(sock) => {
                let mut buf = vec![0u8; 65_535];
                let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
                    .await
                    .map_err(|_| TransportError::Timeout("TURN recv timed out".to_string()))??;
                buf.truncate(n);
                Ok(buf)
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
}

impl TurnUdpAllocation {
    pub async fn send_channel(&self, payload: &[u8]) -> Result<(), TransportError> {
        let max_len = match &self.io {
            TurnTransportIo::Udp(_) => 65_503,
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
            // Skip interleaved ChannelData frames (top 2 bits == 01) while awaiting Refresh reply.
            if buf.first().is_some_and(|b| (b & 0xc0) == 0x40) {
                continue;
            }
            let _ = verify_stun_reply(&buf, &tx, 0x0104, check_key)?;
            return Ok(());
        }
    }
}

async fn resolve_turn_addr(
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

fn verify_stun_reply(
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
            TurnTransportIo::Udp(sock)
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
            TurnTransportIo::Udp(sock)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;

    #[test]
    fn md5_vector_and_channel_data_roundtrip() {
        // RFC 1321 test vector: MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
        assert_eq!(
            hex::encode(md5_digest(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        let cd = encode_channel_data(0x4000, b"wg-pkt");
        let Some((ch, payload)) = decode_channel_data(&cd) else {
            panic!("channel data decode failed");
        };
        assert_eq!(ch, 0x4000);
        assert_eq!(payload, b"wg-pkt");
    }

    #[tokio::test]
    async fn turn_udp_allocate_challenge_bind_and_channel_echo_loopback() {
        let Ok(srv) = UdpSocket::bind("127.0.0.1:0").await else {
            panic!("bind");
        };
        let Ok(srv_addr) = srv.local_addr() else {
            panic!("addr");
        };
        let key = md5_turn_long_term_key("user1", "bootfi.test", "secret1");
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut seen_auth = false;
            loop {
                let Ok((n, from)) = srv.recv_from(&mut buf).await else {
                    return;
                };
                if let Some((ch, data)) = decode_channel_data(&buf[..n]) {
                    let echo = encode_channel_data(ch, data);
                    let _ = srv.send_to(&echo, from).await;
                    return;
                }
                let Some(msg) = parse_stun_message(&buf[..n]) else {
                    continue;
                };
                let reply = match msg.msg_type {
                    MSG_ALLOCATE_REQ if !seen_auth => {
                        seen_auth = true;
                        build_stun_message(
                            MSG_ALLOCATE_ERR,
                            &msg.tx_id,
                            &[
                                (ATTR_ERROR_CODE, vec![0, 0, 4, 1]),
                                (ATTR_REALM, b"bootfi.test".to_vec()),
                                (ATTR_NONCE, b"nonce123".to_vec()),
                            ],
                            None,
                        )
                    }
                    MSG_ALLOCATE_REQ => {
                        let Ok(relayed) = "198.51.100.9:49152".parse::<SocketAddr>() else {
                            return;
                        };
                        build_stun_message(
                            MSG_ALLOCATE_OK,
                            &msg.tx_id,
                            &[(
                                ATTR_XOR_RELAYED_ADDRESS,
                                encode_xor_addr(relayed, &msg.tx_id),
                            )],
                            Some(&key),
                        )
                    }
                    MSG_CREATE_PERM_REQ => build_stun_message(0x0108, &msg.tx_id, &[], Some(&key)),
                    MSG_CHANNEL_BIND_REQ => build_stun_message(0x0109, &msg.tx_id, &[], Some(&key)),
                    _ => continue,
                };
                let _ = srv.send_to(&reply, from).await;
            }
        });

        let cfg = TurnRelayConfig {
            host: "127.0.0.1".to_string(),
            port: srv_addr.port(),
            transport: TurnTransport::Udp,
            sni: String::new(),
            username: "user1".to_string(),
            password_ref: "turn_pw".to_string(),
            peer_addr: "203.0.113.42:51820".to_string(),
            allow_ipv6: false,
        };
        let Ok(peer) = "203.0.113.42:51820".parse::<SocketAddr>() else {
            panic!("peer parse");
        };
        let alloc = match allocate_turn_udp(
            &cfg,
            "secret1",
            peer,
            Duration::from_secs(2),
            &NoopProtector,
        )
        .await
        {
            Ok(a) => a,
            Err(e) => panic!("allocate_turn_udp failed: {e}"),
        };
        assert_eq!(alloc.relayed_addr.to_string(), "198.51.100.9:49152");
        if let Err(e) = alloc.send_channel(b"turn-wg-echo").await {
            panic!("send_channel failed: {e}");
        }
        match alloc.recv_channel(Duration::from_secs(2)).await {
            Ok(data) => assert_eq!(&data, b"turn-wg-echo"),
            Err(e) => panic!("recv_channel failed: {e}"),
        }
        let _ = srv_task.await;
    }

    #[test]
    fn turn_verify_stun_reply_rejects_tampered_integrity_and_bad_tx() {
        let key = md5_turn_long_term_key("u", "r", "p");
        let tx = [1u8; 12];
        let mut msg = build_stun_message(MSG_ALLOCATE_OK, &tx, &[], Some(&key));
        assert!(verify_stun_reply(&msg, &tx, MSG_ALLOCATE_OK, Some(&key)).is_ok());
        assert!(verify_stun_reply(&msg, &[2u8; 12], MSG_ALLOCATE_OK, Some(&key)).is_err());
        let last = msg.len() - 1;
        msg[last] ^= 0x01;
        assert!(matches!(
            verify_stun_reply(&msg, &tx, MSG_ALLOCATE_OK, Some(&key)),
            Err(TransportError::Auth(_))
        ));
    }

    #[test]
    fn iter2_parse_stun_message_stops_at_message_integrity() {
        let key = md5_turn_long_term_key("u", "r", "p");
        let tx = [9u8; 12];
        let mut msg = build_stun_message(MSG_ALLOCATE_OK, &tx, &[], Some(&key));
        // Append a spoofed XOR-RELAYED-ADDRESS attribute AFTER MESSAGE-INTEGRITY.
        let mut spoof = [0u8; 8];
        spoof[1] = 0x01; // IPv4
        let port = 12345u16 ^ (STUN_MAGIC_COOKIE >> 16) as u16;
        spoof[2..4].copy_from_slice(&port.to_be_bytes());
        let ip = u32::from_be_bytes([203, 0, 113, 99]) ^ STUN_MAGIC_COOKIE;
        spoof[4..8].copy_from_slice(&ip.to_be_bytes());
        push_attr(&mut msg, ATTR_XOR_RELAYED_ADDRESS, &spoof);
        let body_len = (msg.len() - 20) as u16;
        msg[2..4].copy_from_slice(&body_len.to_be_bytes());

        let Some(parsed) = parse_stun_message(&msg) else {
            panic!("parse_stun_message returned None");
        };
        assert!(parsed.relayed_addr.is_none());
    }
}
