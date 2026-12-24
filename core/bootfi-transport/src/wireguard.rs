use crate::error::TransportError;
use crate::socket::{bind_udp_protected, SocketProtector};
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, SecretBundle, WireGuardConfig};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex;
use rand::Rng as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

const WG_TYPE_INIT: u32 = 1;
const WG_TYPE_RESP: u32 = 2;
const WG_TYPE_COOKIE: u32 = 3;
const WG_TYPE_DATA: u32 = 4;

const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;
const WG_COOKIE_LEN: usize = 64;
const WG_DATA_MIN_LEN: usize = 32;

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn header_matches(val: u32, lo: u32, hi: Option<u32>) -> bool {
    let max = hi.unwrap_or(lo);
    (lo..=max).contains(&val)
}

fn pick_header(lo: u32, hi: Option<u32>, rng: &mut impl rand::Rng) -> u32 {
    let max = hi.unwrap_or(lo).max(lo);
    if max == lo {
        lo
    } else {
        rng.gen_range(lo..=max)
    }
}

/// Evaluates an AmneziaWG 2.0/3.1 CPS (`Custom Protocol Signature`) expression for `I1..=I5`.
/// Supports `<b 0xHEX>`, `<t>` (Unix u32 BE), `<r N>`, `<rc N>`, and `<rd N>`.
pub fn build_awg_cps_packet(expr: &str) -> Result<Vec<u8>, TransportError> {
    let mut rest = expr.trim();
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(128);
    let mut rng = rand::thread_rng();
    while !rest.is_empty() {
        let Some(after_lt) = rest.strip_prefix('<') else {
            return Err(TransportError::InvalidConfig(
                "malformed AWG CPS tag".to_string(),
            ));
        };
        let Some(gt) = after_lt.find('>') else {
            return Err(TransportError::InvalidConfig(
                "unclosed AWG CPS tag".to_string(),
            ));
        };
        let tag = after_lt[..gt].trim();
        rest = after_lt[gt + 1..].trim_start();

        static CPS_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let parts: Vec<&str> = tag.split_whitespace().collect();
        match parts.as_slice() {
            ["t"] => {
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&secs.to_be_bytes());
            }
            ["c"] => {
                let ctr = CPS_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                out.extend_from_slice(&ctr.to_be_bytes());
            }
            ["b", hex_raw] => {
                let h = hex_raw
                    .strip_prefix("0x")
                    .or_else(|| hex_raw.strip_prefix("0X"))
                    .unwrap_or(hex_raw);
                if h.is_empty() || h.len() > 2800 || h.len() % 2 != 0 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <b> hex literal exceeds maximum allowed length".to_string(),
                    ));
                }
                let bytes = hex::decode(h).map_err(|_| {
                    TransportError::InvalidConfig(
                        "invalid hex bytes in AWG CPS <b> tag".to_string(),
                    )
                })?;
                out.extend_from_slice(&bytes);
            }
            ["rc", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <rc> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <rc> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                for _ in 0..n {
                    let c = if rng.gen_bool(0.5) {
                        rng.gen_range(b'A'..=b'Z')
                    } else {
                        rng.gen_range(b'a'..=b'z')
                    };
                    out.push(c);
                }
            }
            ["rd", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <rd> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <rd> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                for _ in 0..n {
                    out.push(rng.gen_range(b'0'..=b'9'));
                }
            }
            ["r", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <r> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <r> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                let start = out.len();
                out.resize(start + n, 0);
                rng.fill(&mut out[start..]);
            }
            _ => {
                return Err(TransportError::InvalidConfig(format!(
                    "unsupported AWG CPS tag '<{tag}>'"
                )));
            }
        }
        if out.len() > 1400 {
            return Err(TransportError::InvalidConfig(
                "AWG CPS signature packet exceeds 1400 bytes".to_string(),
            ));
        }
    }
    Ok(out)
}

fn validate_awg_params(awg: &AmneziaWgConfig) -> Result<(), TransportError> {
    if awg.jc > 128 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jc must be between 0 and 128".to_string(),
        ));
    }
    if awg.jmax > 1280 || awg.jmin > awg.jmax {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280".to_string(),
        ));
    }
    if awg.jc > 0 && awg.jmax == 0 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jmax must be >= 1 when Jc > 0".to_string(),
        ));
    }
    if awg.s1 > 1132 || awg.s2 > 1188 || awg.s3 > 1188 || awg.s4 > 1188 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1–S4 exceed MTU limits".to_string(),
        ));
    }
    if awg.s1.saturating_add(56) == awg.s2 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1 + 56 must not equal S2".to_string(),
        ));
    }
    if awg.s3 > 0 && awg.s1.saturating_add(84) == awg.s3 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1 + 84 must not equal S3".to_string(),
        ));
    }
    if awg.s3 > 0 && awg.s2.saturating_add(28) == awg.s3 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S2 + 28 must not equal S3".to_string(),
        ));
    }
    let mut ranges = [
        (awg.h1, awg.h1_max.unwrap_or(awg.h1)),
        (awg.h2, awg.h2_max.unwrap_or(awg.h2)),
        (awg.h3, awg.h3_max.unwrap_or(awg.h3)),
        (awg.h4, awg.h4_max.unwrap_or(awg.h4)),
    ];
    if ranges.iter().any(|&(lo, hi)| lo == 0 || hi < lo) {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic headers/ranges must be non-zero with max >= min".to_string(),
        ));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 <= w[0].1) {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic header ranges must not overlap".to_string(),
        ));
    }
    for cps in [
        awg.i1.as_deref(),
        awg.i2.as_deref(),
        awg.i3.as_deref(),
        awg.i4.as_deref(),
        awg.i5.as_deref(),
    ] {
        if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = build_awg_cps_packet(expr)?;
        }
    }
    Ok(())
}

/// Applies AmneziaWG (AWG 1.0 / 2.0 / 3.1) header substitution (static or range-randomized)
/// and `S1..=S4` random prefix padding to a WireGuard packet.
pub fn obfuscate_wg_packet(wg_pkt: &[u8], awg: &AmneziaWgConfig) -> Vec<u8> {
    let Some(msg_type) = read_le_u32(wg_pkt, 0) else {
        return wg_pkt.to_vec();
    };
    let mut rng = rand::thread_rng();
    match msg_type {
        WG_TYPE_INIT => {
            let s1 = usize::from(awg.s1);
            let mut out = vec![0u8; s1 + wg_pkt.len()];
            if s1 > 0 {
                rng.fill(&mut out[..s1]);
            }
            out[s1..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h1, awg.h1_max, &mut rng);
            out[s1..s1 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_RESP => {
            let s2 = usize::from(awg.s2);
            let mut out = vec![0u8; s2 + wg_pkt.len()];
            if s2 > 0 {
                rng.fill(&mut out[..s2]);
            }
            out[s2..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h2, awg.h2_max, &mut rng);
            out[s2..s2 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_COOKIE => {
            let s3 = usize::from(awg.s3);
            let mut out = vec![0u8; s3 + wg_pkt.len()];
            if s3 > 0 {
                rng.fill(&mut out[..s3]);
            }
            out[s3..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h3, awg.h3_max, &mut rng);
            out[s3..s3 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_DATA => {
            let s4 = usize::from(awg.s4);
            let mut out = vec![0u8; s4 + wg_pkt.len()];
            if s4 > 0 {
                rng.fill(&mut out[..s4]);
            }
            out[s4..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h4, awg.h4_max, &mut rng);
            out[s4..s4 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        _ => wg_pkt.to_vec(),
    }
}

/// Validates and strips AmneziaWG (AWG 1.0 / 2.0 / 3.1) framing back into a standard WireGuard packet.
/// Returns `None` for junk/CPS packets or non-matching noise so callers can safely drop them.
pub fn deobfuscate_wg_packet(raw: &[u8], awg: &AmneziaWgConfig) -> Option<Vec<u8>> {
    deobfuscate_wg_packet_with_hint(raw, awg, false)
}

/// Hint-aware AWG deobfuscation: when `established` is true, checks Data (`H4`/`S4`) before
/// fixed-size control frames so data packets matching control lengths are not misclassified.
pub fn deobfuscate_wg_packet_with_hint(
    raw: &[u8],
    awg: &AmneziaWgConfig,
    established: bool,
) -> Option<Vec<u8>> {
    let s1 = usize::from(awg.s1);
    let s2 = usize::from(awg.s2);
    let s3 = usize::from(awg.s3);
    let s4 = usize::from(awg.s4);
    let check_data = || {
        if raw.len() >= WG_DATA_MIN_LEN + s4
            && read_le_u32(raw, s4).is_some_and(|v| header_matches(v, awg.h4, awg.h4_max))
        {
            let mut out = raw[s4..].to_vec();
            out[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
            Some(out)
        } else {
            None
        }
    };
    if established {
        if let Some(data_pkt) = check_data() {
            return Some(data_pkt);
        }
    }
    if raw.len() == WG_INIT_LEN + s1
        && read_le_u32(raw, s1).is_some_and(|v| header_matches(v, awg.h1, awg.h1_max))
    {
        let mut out = raw[s1..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_INIT.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_RESP_LEN + s2
        && read_le_u32(raw, s2).is_some_and(|v| header_matches(v, awg.h2, awg.h2_max))
    {
        let mut out = raw[s2..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_RESP.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_COOKIE_LEN + s3
        && read_le_u32(raw, s3).is_some_and(|v| header_matches(v, awg.h3, awg.h3_max))
    {
        let mut out = raw[s3..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_COOKIE.to_le_bytes());
        Some(out)
    } else {
        check_data()
    }
}

/// Builds the full sequence of UDP datagrams for an outbound WireGuard packet under AmneziaWG 1.0/2.0/3.1.
/// Prepends optional `I1..=I5` CPS signature packets and `Jc` random junk datagrams before Handshake Initiation.
pub fn build_outbound_wire_packets(wg_pkt: &[u8], awg: &AmneziaWgConfig) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(5 + usize::from(awg.jc) + 1);
    if read_le_u32(wg_pkt, 0) == Some(WG_TYPE_INIT) {
        for cps in [
            awg.i1.as_deref(),
            awg.i2.as_deref(),
            awg.i3.as_deref(),
            awg.i4.as_deref(),
            awg.i5.as_deref(),
        ] {
            if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(pkt) = build_awg_cps_packet(expr) {
                    if !pkt.is_empty() {
                        out.push(pkt);
                    }
                }
            }
        }
    }
    if read_le_u32(wg_pkt, 0) == Some(WG_TYPE_INIT) && awg.jc > 0 && awg.jmax > 0 {
        let mut rng = rand::thread_rng();
        let low = usize::from(awg.jmin.min(awg.jmax));
        let high = usize::from(awg.jmax);
        let s1 = usize::from(awg.s1);
        for _ in 0..awg.jc {
            let len = rng.gen_range(low..=high);
            let mut junk = vec![0u8; len];
            if len > 0 {
                rng.fill(&mut junk[..]);
            }
            if deobfuscate_wg_packet(&junk, awg).is_some() {
                if !junk.is_empty() {
                    junk[0] ^= 0xff;
                }
                if s1 < junk.len() {
                    junk[s1] ^= 0xff;
                }
            }
            out.push(junk);
        }
    }
    out.push(obfuscate_wg_packet(wg_pkt, awg));
    out
}

/// Result of feeding an inbound UDP datagram from the WireGuard peer into `decapsulate`.
#[derive(Debug)]
pub enum DecapsulateOutcome {
    None,
    WriteToPeer(Vec<u8>),
    IpPacket(Vec<u8>),
}

/// Userspace WireGuard IP-level tunnel backed by `boringtun` and a protected UDP socket,
/// with optional AmneziaWG (AWG 1.0) wire obfuscation.
pub struct WireGuardTunnel {
    tunn: Mutex<Tunn>,
    udp: UdpSocket,
    peer_addr: Mutex<SocketAddr>,
    mtu: u16,
    obfuscation: Option<AmneziaWgConfig>,
    connected: AtomicBool,
}

impl WireGuardTunnel {
    /// Constructs a new WireGuard tunnel bound to a protected UDP socket.
    pub fn new(
        cfg: &WireGuardConfig,
        secrets: &SecretBundle,
        resolved_peer: SocketAddr,
        protector: &dyn SocketProtector,
    ) -> Result<Self, TransportError> {
        if let Some(ref awg) = cfg.obfuscation {
            validate_awg_params(awg)?;
        }
        let priv_b64 = secrets
            .get(&cfg.private_key_ref)
            .ok_or_else(|| {
                TransportError::InvalidConfig(format!(
                    "missing WireGuard private key '{}'",
                    cfg.private_key_ref
                ))
            })?
            .expose();
        let priv_bytes = decode_key_32(priv_b64, "private_key")?;
        let pub_bytes = decode_key_32(&cfg.peer_public_key_b64, "peer_public_key")?;

        let psk_bytes = match &cfg.preshared_key_ref {
            Some(psk_ref) => {
                let psk_val = secrets.get(psk_ref).ok_or_else(|| {
                    TransportError::InvalidConfig(format!(
                        "missing WireGuard preshared key '{psk_ref}'"
                    ))
                })?;
                Some(decode_key_32(psk_val.expose(), "preshared_key")?)
            }
            None => None,
        };

        let static_priv = StaticSecret::from(priv_bytes);
        let peer_pub = PublicKey::from(pub_bytes);

        let tunn = Tunn::new(
            static_priv,
            peer_pub,
            psk_bytes,
            cfg.keepalive_secs,
            0,
            None,
        );

        let bind_ip = if resolved_peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let udp = bind_udp_protected(SocketAddr::new(bind_ip, 0), protector)?;

        Ok(Self {
            tunn: Mutex::new(tunn),
            udp,
            peer_addr: Mutex::new(resolved_peer),
            mtu: cfg.mtu,
            obfuscation: cfg.obfuscation.clone(),
            connected: AtomicBool::new(false),
        })
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn is_handshake_established(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Updates the peer UDP endpoint (e.g. after network change or NAT64 re-resolution).
    pub fn set_peer_addr(&self, addr: SocketAddr) {
        *self.peer_addr.lock() = addr;
    }

    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer_addr.lock()
    }

    async fn send_wire_packet_to(
        &self,
        wg_pkt: &[u8],
        target: SocketAddr,
    ) -> Result<(), TransportError> {
        if let Some(ref awg) = self.obfuscation {
            let pkts = build_outbound_wire_packets(wg_pkt, awg);
            for pkt in pkts {
                self.udp.send_to(&pkt, target).await?;
            }
        } else {
            self.udp.send_to(wg_pkt, target).await?;
        }
        Ok(())
    }

    async fn send_wire_packet(&self, wg_pkt: &[u8]) -> Result<(), TransportError> {
        self.send_wire_packet_to(wg_pkt, self.peer_addr()).await
    }

    /// Initiates a Noise IK handshake packet if not yet established.
    pub async fn send_handshake_initiation(&self) -> Result<(), TransportError> {
        let mut dst = vec![0u8; 2048];
        let packet_to_send = {
            let mut tunn = self.tunn.lock();
            match tunn.format_handshake_initiation(&mut dst, false) {
                TunnResult::WriteToNetwork(slice) => Some(slice.to_vec()),
                _ => None,
            }
        };
        if let Some(pkt) = packet_to_send {
            self.send_wire_packet(&pkt).await?;
        }
        Ok(())
    }

    /// Encapsulates a raw IP packet from TUN and transmits it to the WireGuard peer.
    pub async fn send_ip_packet(&self, ip_packet: &[u8]) -> Result<(), TransportError> {
        if ip_packet.len() > usize::from(self.mtu) {
            return Err(TransportError::MtuExceeded {
                size: ip_packet.len(),
                mtu: self.mtu,
            });
        }
        let mut dst = vec![0u8; ip_packet.len() + 148];
        let to_send = {
            let mut tunn = self.tunn.lock();
            match tunn.encapsulate(ip_packet, &mut dst) {
                TunnResult::WriteToNetwork(slice) => Some(slice.to_vec()),
                TunnResult::Done => None,
                TunnResult::Err(err) => {
                    return Err(TransportError::Protocol(format!(
                        "WireGuard encapsulate error: {err:?}"
                    )));
                }
                _ => None,
            }
        };
        if let Some(pkt) = to_send {
            self.send_wire_packet(&pkt).await?;
        }
        Ok(())
    }

    /// Receives one UDP datagram from the WireGuard peer and decapsulates it.
    /// Silently discards AmneziaWG junk/non-matching datagrams and automatically replies to
    /// handshake/keepalive control packets as required by `boringtun`.
    pub async fn recv_and_decapsulate(
        &self,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let max_s = self
            .obfuscation
            .as_ref()
            .map(|a| usize::from(a.s1.max(a.s2).max(a.s3).max(a.s4)))
            .unwrap_or(0);
        let buf_cap = (usize::from(self.mtu) + max_s + 256).clamp(4096, 12_288);
        let mut rx_buf = vec![0u8; buf_cap];
        let mut out_buf = vec![0u8; buf_cap];

        enum Action {
            Ip(Vec<u8>),
            WriteThenDrain(Vec<u8>, SocketAddr),
            None,
        }

        let action = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(TransportError::Timeout(
                    "WireGuard UDP recv timed out".to_string(),
                ));
            }
            let (n, from) = tokio::time::timeout(remaining, self.udp.recv_from(&mut rx_buf))
                .await
                .map_err(|_| {
                    TransportError::Timeout("WireGuard UDP recv timed out".to_string())
                })??;
            let raw = &rx_buf[..n];

            let cleaned_storage;
            let datagram: &[u8] = if let Some(ref awg) = self.obfuscation {
                let established = self.connected.load(Ordering::Acquire);
                let Some(decoded) = deobfuscate_wg_packet_with_hint(raw, awg, established) else {
                    continue;
                };
                cleaned_storage = decoded;
                &cleaned_storage
            } else {
                raw
            };

            let mut tunn = self.tunn.lock();
            match tunn.decapsulate(Some(from.ip()), datagram, &mut out_buf) {
                TunnResult::WriteToTunnelV4(slice, _) | TunnResult::WriteToTunnelV6(slice, _) => {
                    self.connected.store(true, Ordering::Release);
                    self.set_peer_addr(from);
                    break Action::Ip(slice.to_vec());
                }
                TunnResult::WriteToNetwork(slice) => {
                    if read_le_u32(slice, 0) != Some(WG_TYPE_COOKIE) {
                        self.connected.store(true, Ordering::Release);
                        self.set_peer_addr(from);
                    }
                    break Action::WriteThenDrain(slice.to_vec(), from);
                }
                TunnResult::Done => break Action::None,
                TunnResult::Err(_) => {
                    // Discard malformed/unauthenticated datagrams without tearing down the tunnel.
                    continue;
                }
            }
        };

        match action {
            Action::Ip(ip_pkt) => Ok(Some(ip_pkt)),
            Action::WriteThenDrain(to_send, reply_target) => {
                self.send_wire_packet_to(&to_send, reply_target).await?;
                // Drain any queued packets pending handshake completion.
                loop {
                    let mut drain_buf = vec![0u8; 4096];
                    let next = {
                        let mut tunn = self.tunn.lock();
                        match tunn.decapsulate(Some(reply_target.ip()), &[], &mut drain_buf) {
                            TunnResult::WriteToNetwork(slice) => Some(slice.to_vec()),
                            _ => None,
                        }
                    };
                    let Some(pkt) = next else {
                        break;
                    };
                    self.send_wire_packet_to(&pkt, reply_target).await?;
                }
                Ok(None)
            }
            Action::None => Ok(None),
        }
    }

    /// Drives WireGuard rekey/keepalive timers and sends any emitted packet.
    pub async fn tick_timers(&self) -> Result<(), TransportError> {
        let mut dst = vec![0u8; 2048];
        let to_send = {
            let mut tunn = self.tunn.lock();
            match tunn.update_timers(&mut dst) {
                TunnResult::WriteToNetwork(slice) => Some(slice.to_vec()),
                TunnResult::Err(err) => {
                    self.connected.store(false, Ordering::Release);
                    return Err(TransportError::Protocol(format!(
                        "WireGuard timer error: {err:?}"
                    )));
                }
                _ => None,
            }
        };
        if let Some(pkt) = to_send {
            self.send_wire_packet(&pkt).await?;
        }
        Ok(())
    }

    /// Returns the local UDP port bound by this tunnel (useful for tests).
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.udp.local_addr()?)
    }
}

fn decode_key_32(b64: &str, label: &str) -> Result<[u8; 32], TransportError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| TransportError::InvalidConfig(format!("invalid base64 for {label}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TransportError::InvalidConfig(format!("{label} must be 32 bytes")))?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn awg_2_3_ranges_s3_s4_and_cps_roundtrip() {
        let awg = AmneziaWgConfig {
            jc: 2,
            jmin: 20,
            jmax: 40,
            s1: 12,
            s2: 18,
            s3: 9,
            s4: 7,
            h1: 1000,
            h1_max: Some(1010),
            h2: 2000,
            h2_max: Some(2010),
            h3: 3000,
            h3_max: Some(3010),
            h4: 4000,
            h4_max: Some(4010),
            i1: Some("<b 0xc000000001><rc 4><t><rd 3><r 8>".to_string()),
            i2: None,
            i3: None,
            i4: None,
            i5: None,
        };
        assert!(validate_awg_params(&awg).is_ok());

        // Init packet emits CPS I1 + Jc junk + obfuscated Init.
        let mut init = vec![0u8; WG_INIT_LEN];
        init[0..4].copy_from_slice(&WG_TYPE_INIT.to_le_bytes());
        let wire = build_outbound_wire_packets(&init, &awg);
        assert_eq!(wire.len(), 1 + 2 + 1);
        assert_eq!(&wire[0][..5], &[0xc0, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(wire[0].len(), 5 + 4 + 4 + 3 + 8);
        assert_eq!(deobfuscate_wg_packet(&wire[3], &awg), Some(init));

        // Cookie (S3) and Data (S4) roundtrip cleanly within H3/H4 ranges.
        let mut cookie = vec![0x33u8; WG_COOKIE_LEN];
        cookie[0..4].copy_from_slice(&WG_TYPE_COOKIE.to_le_bytes());
        let obf_cookie = obfuscate_wg_packet(&cookie, &awg);
        assert_eq!(obf_cookie.len(), WG_COOKIE_LEN + 9);
        assert_eq!(deobfuscate_wg_packet(&obf_cookie, &awg), Some(cookie));

        let mut data = vec![0x44u8; WG_DATA_MIN_LEN + 16];
        data[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
        let obf_data = obfuscate_wg_packet(&data, &awg);
        assert_eq!(obf_data.len(), data.len() + 7);
        assert_eq!(deobfuscate_wg_packet(&obf_data, &awg), Some(data));
    }
}
