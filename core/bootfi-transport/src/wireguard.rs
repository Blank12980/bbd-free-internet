use crate::error::TransportError;
use crate::socket::{bind_udp_protected, SocketProtector};
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, SecretBundle, WireGuardConfig};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex;
use rand::Rng as _;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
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
    if awg.s1 > 1132 || awg.s2 > 1188 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1/S2 exceed MTU limits".to_string(),
        ));
    }
    if awg.s1.saturating_add(56) == awg.s2 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1 + 56 must not equal S2".to_string(),
        ));
    }
    let headers = [awg.h1, awg.h2, awg.h3, awg.h4];
    if headers.contains(&0) {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic headers must be non-zero".to_string(),
        ));
    }
    if headers.into_iter().collect::<BTreeSet<u32>>().len() != 4 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic headers must be distinct".to_string(),
        ));
    }
    Ok(())
}

/// Applies AmneziaWG (AWG 1.0) header substitution and S1/S2 random padding to a WireGuard packet.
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
            out[s1..s1 + 4].copy_from_slice(&awg.h1.to_le_bytes());
            out
        }
        WG_TYPE_RESP => {
            let s2 = usize::from(awg.s2);
            let mut out = vec![0u8; s2 + wg_pkt.len()];
            if s2 > 0 {
                rng.fill(&mut out[..s2]);
            }
            out[s2..].copy_from_slice(wg_pkt);
            out[s2..s2 + 4].copy_from_slice(&awg.h2.to_le_bytes());
            out
        }
        WG_TYPE_COOKIE => {
            let mut out = wg_pkt.to_vec();
            out[0..4].copy_from_slice(&awg.h3.to_le_bytes());
            out
        }
        WG_TYPE_DATA => {
            let mut out = wg_pkt.to_vec();
            out[0..4].copy_from_slice(&awg.h4.to_le_bytes());
            out
        }
        _ => wg_pkt.to_vec(),
    }
}

/// Validates and strips AmneziaWG (AWG 1.0) framing back into a standard WireGuard packet.
/// Returns `None` for junk packets or non-matching noise so callers can safely drop them.
pub fn deobfuscate_wg_packet(raw: &[u8], awg: &AmneziaWgConfig) -> Option<Vec<u8>> {
    let s1 = usize::from(awg.s1);
    let s2 = usize::from(awg.s2);
    if raw.len() == WG_INIT_LEN + s1 && read_le_u32(raw, s1) == Some(awg.h1) {
        let mut out = raw[s1..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_INIT.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_RESP_LEN + s2 && read_le_u32(raw, s2) == Some(awg.h2) {
        let mut out = raw[s2..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_RESP.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_COOKIE_LEN && read_le_u32(raw, 0) == Some(awg.h3) {
        let mut out = raw.to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_COOKIE.to_le_bytes());
        Some(out)
    } else if raw.len() >= WG_DATA_MIN_LEN && read_le_u32(raw, 0) == Some(awg.h4) {
        let mut out = raw.to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
        Some(out)
    } else {
        None
    }
}

/// Builds the full sequence of UDP datagrams for an outbound WireGuard packet under AmneziaWG.
/// Prepends `Jc` random junk datagrams (`Jmin..=Jmax` bytes) before Handshake Initiation packets.
pub fn build_outbound_wire_packets(wg_pkt: &[u8], awg: &AmneziaWgConfig) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(usize::from(awg.jc) + 1);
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
        let mut rx_buf = vec![0u8; 4096];
        let mut out_buf = vec![0u8; 4096];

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
                let Some(decoded) = deobfuscate_wg_packet(raw, awg) else {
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
                    self.connected.store(true, Ordering::Release);
                    if read_le_u32(slice, 0) != Some(WG_TYPE_COOKIE) {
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
