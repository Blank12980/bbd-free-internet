use bootfi_model::LocalCompatProfile;
use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

use super::fake_send::UdpTtlRestoreGuard;
use super::sni_inspect::*;
use super::sock_opts::*;

/// Builds a 1200-byte forged QUIC v2 Long Header decoy sharing DCID/SCID with a QUIC v1 Initial.
pub fn build_quic_v2_upgrade_decoy(real_quic_initial: &[u8]) -> Option<Vec<u8>> {
    // QUIC v1 Long Header: first byte has bit 0x80 set, version bytes [1..5] == 0x00000001
    if real_quic_initial.len() < 7 || (real_quic_initial[0] & 0x80) == 0 {
        return None;
    }
    if real_quic_initial[1..5] != [0x00, 0x00, 0x00, 0x01] {
        return None;
    }
    let dcid_len = real_quic_initial[5] as usize;
    let scid_len_idx = 6 + dcid_len;
    if scid_len_idx >= real_quic_initial.len() {
        return None;
    }
    let scid_len = real_quic_initial[scid_len_idx] as usize;
    let header_end = scid_len_idx + 1 + scid_len;
    if header_end > real_quic_initial.len() || dcid_len > 20 || scid_len > 20 {
        return None;
    }

    let mut out = vec![0u8; 1200];
    // QUIC v2 Initial header byte + version 0x6b3343cf + identical DCID/SCID
    out[0] = 0xd0;
    out[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    out[5..header_end].copy_from_slice(&real_quic_initial[5..header_end]);
    Some(out)
}

pub(super) fn build_pseudo_quic_decoy(seed: u8, len: usize) -> Vec<u8> {
    let mut decoy = Vec::with_capacity(len.max(64));
    decoy.extend_from_slice(&[0xc3, 0x00, 0x00, 0x00, 0x01, 0x08]);
    for i in 0..8u8 {
        decoy.push(0x41u8.wrapping_add(seed).wrapping_add(i));
    }
    decoy.push(0x00);
    while decoy.len() < len.max(64) {
        let idx = decoy.len() as u8;
        decoy.push(idx.wrapping_mul(37) ^ seed.wrapping_add(0x5a));
    }
    decoy
}

pub(super) fn build_stun_voice_decoy(seed: u8) -> Vec<u8> {
    let mut decoy = Vec::with_capacity(48);
    // STUN Binding Request header + magic cookie 0x2112a442
    decoy.extend_from_slice(&[0x00, 0x01, 0x00, 0x1c, 0x21, 0x12, 0xa4, 0x42]);
    for i in 0..40u8 {
        decoy.push(0x73u8.wrapping_add(i.wrapping_mul(13)) ^ seed);
    }
    decoy
}

/// Sends userspace UDP compatibility datagrams on QUIC Initial packets and (optionally)
/// voice ICE/STUN/Discord discovery handshakes using TTL-bounded realistic decoys so active
/// media RTP packets stay untouched.
pub async fn send_udp_with_compat(
    sock: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<usize> {
    let is_quic_v1_initial = payload.len() >= 120
        && (payload[0] & 0xf0) == 0xc0
        && payload[1..5] == [0x00, 0x00, 0x00, 0x01];
    let is_quic_v2_initial = payload.len() >= 120
        && (payload[0] & 0xf0) == 0xd0
        && payload[1..5] == [0x6b, 0x33, 0x43, 0xcf];
    let is_quic_initial = is_quic_v1_initial || is_quic_v2_initial;
    let is_voice_handshake = profile.udp_voice_compat && is_voice_discovery_udp(payload);
    let decoy_count = profile.udp_decoy_count.min(8);
    let need_decoys = (profile.quic_upgrade_v2 && is_quic_v1_initial)
        || ((is_quic_v1_initial || is_voice_handshake) && decoy_count > 0);

    if need_decoys && !is_loopback_ip(target.ip()) && profile.fake_ttl > 0 {
        if let Some(orig_ttl) = set_udp_ttl(sock, target, u32::from(profile.fake_ttl.clamp(1, 32)))
        {
            let ttl_guard = UdpTtlRestoreGuard {
                sock,
                target,
                orig_ttl: Some(orig_ttl),
            };

            if profile.quic_upgrade_v2 && is_quic_v1_initial {
                if let Some(decoy) = build_quic_v2_upgrade_decoy(payload) {
                    let _ = sock.send_to(&decoy, target).await;
                }
            }

            if (is_quic_v1_initial || is_voice_handshake) && decoy_count > 0 {
                for round in 0..decoy_count {
                    let decoy = if is_voice_handshake && !is_quic_v1_initial {
                        build_stun_voice_decoy(round)
                    } else {
                        build_pseudo_quic_decoy(round, 64.min(payload.len()))
                    };
                    let _ = sock.send_to(&decoy, target).await;
                }
            }

            drop(ttl_guard);
        }
    }

    // Stage 4.2: Optional high-offset fake CRYPTO frame rewrite (preserves MTU & coalesced tail).
    let rewritten_opt = if profile.quic_fake_crypto && is_quic_initial {
        crate::quic_sni::rewrite_quic_initial_with_fake_crypto(payload, 1280)
    } else {
        None
    };
    let effective_payload = rewritten_opt.as_deref().unwrap_or(payload);

    if is_quic_v1_initial
        && profile.udplen_padding > 0
        && effective_payload.len() + (profile.udplen_padding as usize) <= 1350
    {
        let mut padded =
            Vec::with_capacity(effective_payload.len() + profile.udplen_padding as usize);
        padded.extend_from_slice(effective_payload);
        padded.resize(effective_payload.len() + profile.udplen_padding as usize, 0);
        sock.send_to(&padded, target).await
    } else {
        sock.send_to(effective_payload, target).await
    }
}
