use crate::error::TransportError;
use crate::socket::{bind_udp_protected, SocketProtector};
use base64::Engine as _;
use bootfi_model::{AmneziaWgConfig, SecretBundle, WireGuardConfig};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;

use super::awg_obfs::*;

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

    pub(super) async fn send_wire_packet_to(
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

    pub(super) async fn send_wire_packet(&self, wg_pkt: &[u8]) -> Result<(), TransportError> {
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
        let cap = self.recommended_rx_buf_len();
        let mut rx_buf = vec![0u8; cap];
        let mut out_buf = vec![0u8; cap];
        self.recv_and_decapsulate_into(&mut rx_buf, &mut out_buf, timeout)
            .await
    }

    pub fn recommended_rx_buf_len(&self) -> usize {
        let max_s = self
            .obfuscation
            .as_ref()
            .map(|a| usize::from(a.s1.max(a.s2).max(a.s3).max(a.s4)))
            .unwrap_or(0);
        (usize::from(self.mtu) + max_s + 256).clamp(4096, 12_288)
    }

    /// Receives and decapsulates using caller-owned scratch buffers to avoid per-timeout allocations.
    pub async fn recv_and_decapsulate_into(
        &self,
        rx_buf: &mut Vec<u8>,
        out_buf: &mut Vec<u8>,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let cap = self.recommended_rx_buf_len();
        if rx_buf.len() < cap {
            rx_buf.resize(cap, 0);
        }
        if out_buf.len() < cap {
            out_buf.resize(cap, 0);
        }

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
            let (n, from) = tokio::time::timeout(remaining, self.udp.recv_from(rx_buf))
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
            match tunn.decapsulate(Some(from.ip()), datagram, out_buf) {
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

pub(super) fn decode_key_32(b64: &str, label: &str) -> Result<[u8; 32], TransportError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| TransportError::InvalidConfig(format!("invalid base64 for {label}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TransportError::InvalidConfig(format!("{label} must be 32 bytes")))?;
    Ok(arr)
}
