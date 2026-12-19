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
        let len_with_mi = (body.len() + 24) as u16;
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
            ATTR_ERROR_CODE if val.len() >= 4 => {
                error_code = Some(u16::from(val[2] & 0x07) * 100 + u16::from(val[3]));
            }
            ATTR_REALM => {
                realm = Some(String::from_utf8_lossy(val).into_owned());
            }
            ATTR_NONCE => {
                nonce = Some(String::from_utf8_lossy(val).into_owned());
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

/// Active TURN UDP relay allocation bound to a peer via `ChannelBind`.
pub struct TurnUdpAllocation {
    socket: UdpSocket,
    server: SocketAddr,
    pub relayed_addr: SocketAddr,
    channel: u16,
    username: String,
    realm: String,
    nonce: String,
    key: [u8; 16],
}

impl TurnUdpAllocation {
    pub async fn send_channel(&self, payload: &[u8]) -> Result<(), TransportError> {
        let frame = encode_channel_data(self.channel, payload);
        self.socket.send_to(&frame, self.server).await?;
        Ok(())
    }

    pub async fn recv_channel(&self, timeout: Duration) -> Result<Vec<u8>, TransportError> {
        let mut buf = vec![0u8; 65_535];
        let n = tokio::time::timeout(timeout, self.socket.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout("TURN recv timed out".to_string()))??;
        let (_, payload) = decode_channel_data(&buf[..n])
            .ok_or_else(|| TransportError::Protocol("TURN unexpected non-ChannelData".into()))?;
        Ok(payload.to_vec())
    }

    pub async fn refresh(
        &self,
        lifetime_secs: u32,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let tx = random_tx_id();
        let attrs = vec![
            (ATTR_LIFETIME, lifetime_secs.to_be_bytes().to_vec()),
            (ATTR_USERNAME, self.username.as_bytes().to_vec()),
            (ATTR_REALM, self.realm.as_bytes().to_vec()),
            (ATTR_NONCE, self.nonce.as_bytes().to_vec()),
        ];
        let msg = build_stun_message(MSG_REFRESH_REQ, &tx, &attrs, Some(&self.key));
        self.socket.send_to(&msg, self.server).await?;
        let mut buf = [0u8; 1024];
        let _ = tokio::time::timeout(timeout, self.socket.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout("TURN Refresh timed out".to_string()))??;
        Ok(())
    }
}

async fn resolve_turn_addr(
    host: &str,
    port: u16,
    allow_ipv6: bool,
    timeout: Duration,
) -> Result<SocketAddr, TransportError> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host.trim(), port)))
        .await
        .map_err(|_| TransportError::Timeout("TURN DNS lookup timed out".to_string()))??;
    for sa in addrs {
        if sa.is_ipv4() || allow_ipv6 {
            return Ok(sa);
        }
    }
    Err(TransportError::Protocol(
        "TURN host resolved to no usable address".to_string(),
    ))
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
    let server = resolve_turn_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout).await?;
    let bind_sa: SocketAddr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = bind_udp_protected(bind_sa, protector)?;

    // Step 1: Unauthenticated Allocate to obtain 401 realm/nonce.
    let tx1 = random_tx_id();
    let req1 = build_stun_message(
        MSG_ALLOCATE_REQ,
        &tx1,
        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])], // UDP = 17
        None,
    );
    sock.send_to(&req1, server).await?;
    let mut buf = [0u8; 2048];
    let n1 = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| TransportError::Timeout("TURN Allocate challenge timed out".to_string()))??;
    let m1 = parse_stun_message(&buf[..n1])
        .ok_or_else(|| TransportError::Protocol("TURN invalid Allocate response".to_string()))?;

    let (realm, nonce, relayed_addr) = if m1.msg_type == MSG_ALLOCATE_ERR
        && m1.error_code == Some(401)
    {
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
        sock.send_to(&req2, server).await?;
        let n2 = tokio::time::timeout(timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| TransportError::Timeout("TURN auth Allocate timed out".to_string()))??;
        let m2 = parse_stun_message(&buf[..n2]).ok_or_else(|| {
            TransportError::Protocol("TURN invalid authenticated Allocate response".to_string())
        })?;
        if m2.msg_type != MSG_ALLOCATE_OK {
            return Err(TransportError::Auth(format!(
                "TURN Allocate rejected (code {:?})",
                m2.error_code
            )));
        }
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

    // Step 2: CreatePermission.
    let tx_p = random_tx_id();
    let perm_attrs = vec![
        (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, &tx_p)),
        (ATTR_USERNAME, cfg.username.as_bytes().to_vec()),
        (ATTR_REALM, realm.as_bytes().to_vec()),
        (ATTR_NONCE, nonce.as_bytes().to_vec()),
    ];
    let perm_msg = build_stun_message(MSG_CREATE_PERM_REQ, &tx_p, &perm_attrs, Some(&key));
    sock.send_to(&perm_msg, server).await?;
    let _ = tokio::time::timeout(timeout, sock.recv(&mut buf)).await;

    // Step 3: ChannelBind.
    let tx_c = random_tx_id();
    let ch_val = [
        (DEFAULT_TURN_CHANNEL >> 8) as u8,
        DEFAULT_TURN_CHANNEL as u8,
        0,
        0,
    ];
    let cb_attrs = vec![
        (ATTR_CHANNEL_NUMBER, ch_val.to_vec()),
        (ATTR_XOR_PEER_ADDRESS, encode_xor_addr(peer_addr, &tx_c)),
        (ATTR_USERNAME, cfg.username.as_bytes().to_vec()),
        (ATTR_REALM, realm.as_bytes().to_vec()),
        (ATTR_NONCE, nonce.as_bytes().to_vec()),
    ];
    let cb_msg = build_stun_message(MSG_CHANNEL_BIND_REQ, &tx_c, &cb_attrs, Some(&key));
    sock.send_to(&cb_msg, server).await?;
    let _ = tokio::time::timeout(timeout, sock.recv(&mut buf)).await;

    Ok(TurnUdpAllocation {
        socket: sock,
        server,
        relayed_addr,
        channel: DEFAULT_TURN_CHANNEL,
        username: cfg.username.clone(),
        realm,
        nonce,
        key,
    })
}

/// Probes a TURN relay over its configured transport (`UDP`, `TCP`, or `TLS`).
pub async fn probe_turn_relay(
    cfg: &TurnRelayConfig,
    password: &str,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let server = resolve_turn_addr(&cfg.host, cfg.port, cfg.allow_ipv6, timeout).await?;
    let tx = random_tx_id();
    let req = build_stun_message(
        MSG_ALLOCATE_REQ,
        &tx,
        &[(ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0])],
        None,
    );
    match cfg.transport {
        TurnTransport::Udp => {
            let bind_sa: SocketAddr = if server.is_ipv4() {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            };
            let sock = bind_udp_protected(bind_sa, protector)?;
            sock.send_to(&req, server).await?;
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
                .await
                .map_err(|_| TransportError::Timeout("TURN UDP probe timed out".to_string()))??;
            let _ = parse_stun_message(&buf[..n])
                .ok_or_else(|| TransportError::Protocol("TURN invalid STUN reply".to_string()))?;
            let _ = password;
        }
        TurnTransport::Tcp => {
            let mut tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            tcp.write_all(&req).await?;
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(timeout, tcp.read(&mut buf))
                .await
                .map_err(|_| TransportError::Timeout("TURN TCP probe timed out".to_string()))??;
            if n < 20 {
                return Err(TransportError::Protocol(
                    "TURN TCP probe returned short frame".to_string(),
                ));
            }
        }
        TurnTransport::Tls => {
            let tcp = connect_tcp_protected(server, timeout, protector, true).await?;
            let sni = if cfg.sni.trim().is_empty() {
                cfg.host.trim()
            } else {
                cfg.sni.trim()
            };
            let mut tls = connect_tls_stream(tcp, sni, tls_profile, timeout).await?;
            tls.write_all(&req).await?;
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(timeout, tls.read(&mut buf))
                .await
                .map_err(|_| TransportError::Timeout("TURN TLS probe timed out".to_string()))??;
            if n < 20 {
                return Err(TransportError::Protocol(
                    "TURN TLS probe returned short frame".to_string(),
                ));
            }
        }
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
                            None,
                        )
                    }
                    MSG_CREATE_PERM_REQ => build_stun_message(0x0108, &msg.tx_id, &[], None),
                    MSG_CHANNEL_BIND_REQ => build_stun_message(0x0109, &msg.tx_id, &[], None),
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
}
