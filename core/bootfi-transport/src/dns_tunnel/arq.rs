//! Opt-in non-root encrypted DNS tunnel transport (`dnstt` / `XDNS` pattern).
//!
//! Security & clean-DNS invariants:
//! - Strictly separated from BootFI's clean-DNS resolver (v1.0.2 policy unchanged).
//! - Zero raw IP-spoofing (works on standard non-root Android sockets via DoH, DoT, or UDP).
//! - End-to-end authenticated encryption per tunnel session: ephemeral X25519 DH with the pinned
//!   `server_pubkey_hex` -> SHA-256 directional keys -> `ChaCha20-Poly1305` AEAD per frame.
//! - RFC 4648 lowercase unpadded base32 labels strictly capped at `<= 63` bytes and total QNAME
//!   capped at `<= 253` bytes.

use crate::error::TransportError;
use std::time::{Duration, Instant};

use super::codec_wire::*;

#[inline]
pub(super) fn is_valid_dns_ok_response(resp: &[u8], expected_tx_id: u16) -> bool {
    resp.len() >= 12
        && u16::from_be_bytes([resp[0], resp[1]]) == expected_tx_id
        && (resp[2] & 0x80) != 0
        && (resp[3] & 0x0f) == 0
}

pub(super) fn try_open_dns_dn_frame(
    dn_key: &[u8; 32],
    dn_seq: u64,
    raw_dn: &[u8],
    use_arq: bool,
) -> Result<(u8, Vec<u8>, u64), TransportError> {
    match open_dns_tunnel_frame(dn_key, 2, dn_seq, raw_dn) {
        Ok((flags, plain)) => Ok((flags, plain, dn_seq.saturating_add(1))),
        Err(first_err) if use_arq => {
            // Bounded forward resync when a prior UDP reply was dropped.
            for delta in 1..=8u64 {
                let candidate = dn_seq.saturating_add(delta);
                if let Ok((flags, plain)) = open_dns_tunnel_frame(dn_key, 2, candidate, raw_dn) {
                    return Ok((flags, plain, candidate.saturating_add(1)));
                }
            }
            Err(first_err)
        }
        Err(e) => Err(e),
    }
}

/// Modular RFC 1982 comparison: true iff `a` is strictly greater than `b` in 32-bit sequence space.
#[inline]
pub(super) fn seq_gt(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < (1u32 << 31)
}

#[inline]
pub(super) fn seq_le(a: u32, b: u32) -> bool {
    a == b || b.wrapping_sub(a) < (1u32 << 31)
}

pub(super) const MAX_ARQ_RETRIES: u32 = 8;

/// Sliding-window ARQ engine (`window = 8`) with modular RFC 1982 comparisons,
/// SACK bitmask, Karn's algorithm for RTT estimation, retry cap, and OOO reassembly.
#[derive(Debug)]
pub struct DnsArqSession {
    pub(super) window: usize,
    pub(super) next_send_seq: u32,
    pub(super) send_unacked: std::collections::BTreeMap<u32, (Vec<u8>, Instant, u32)>,
    pub(super) next_recv_seq: u32,
    pub(super) recv_ooo: std::collections::BTreeMap<u32, Vec<u8>>,
    pub(super) srtt_ms: f64,
    pub(super) rttvar_ms: f64,
    pub exceeded_retries: bool,
}

impl Default for DnsArqSession {
    fn default() -> Self {
        Self::new(8)
    }
}

impl DnsArqSession {
    pub fn new(window: usize) -> Self {
        Self::with_start_seq(window, 1)
    }

    pub fn with_start_seq(window: usize, start_seq: u32) -> Self {
        Self {
            window: window.clamp(1, 32),
            next_send_seq: start_seq,
            send_unacked: std::collections::BTreeMap::new(),
            next_recv_seq: start_seq,
            recv_ooo: std::collections::BTreeMap::new(),
            srtt_ms: 180.0,
            rttvar_ms: 90.0,
            exceeded_retries: false,
        }
    }

    pub fn can_send(&self) -> bool {
        self.send_unacked.len() < self.window
    }

    pub fn enqueue_tx(&mut self, payload: Vec<u8>, now: Instant) -> Option<u32> {
        if !self.can_send() {
            return None;
        }
        let seq = self.next_send_seq;
        self.next_send_seq = self.next_send_seq.wrapping_add(1);
        self.send_unacked.insert(seq, (payload, now, 0));
        Some(seq)
    }

    /// Processes cumulative `ack_seq` + 8-bit `sack_mask` (bit `i` confirms `ack_seq + 1 + i`).
    /// Applies Karn's algorithm: skips RTT samples from retransmitted segments (`retries > 0`).
    pub fn on_ack(&mut self, ack_seq: u32, sack_mask: u8, now: Instant) {
        let mut acked = Vec::new();
        for (&seq, (_, sent_at, retries)) in &self.send_unacked {
            let cum_ok = seq_le(seq, ack_seq);
            let diff = seq.wrapping_sub(ack_seq);
            let sack_ok =
                seq_gt(seq, ack_seq) && diff <= 8 && (sack_mask & (1u8 << (diff - 1))) != 0;
            if cum_ok || sack_ok {
                if *retries == 0 {
                    let sample = now.saturating_duration_since(*sent_at).as_millis() as f64;
                    self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * (self.srtt_ms - sample).abs();
                    self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * sample;
                }
                acked.push(seq);
            }
        }
        for s in acked {
            self.send_unacked.remove(&s);
        }
    }

    /// Acknowledges a single packet `seq` without cumulatively dropping earlier unacked packets.
    /// Applies Karn's algorithm: skips RTT samples from retransmitted segments (`retries > 0`).
    pub fn ack_single(&mut self, seq: u32, now: Instant) {
        if let Some((_, sent_at, retries)) = self.send_unacked.remove(&seq) {
            if retries == 0 {
                let sample = now.saturating_duration_since(sent_at).as_millis() as f64;
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * (self.srtt_ms - sample).abs();
                self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * sample;
            }
        }
    }

    pub fn rto(&self) -> Duration {
        let ms = (self.srtt_ms + 4.0 * self.rttvar_ms).clamp(60.0, 2500.0);
        Duration::from_millis(ms as u64)
    }

    pub fn collect_retransmits(&mut self, now: Instant) -> Vec<(u32, Vec<u8>)> {
        let rto = self.rto();
        let mut out = Vec::new();
        for (&seq, (data, sent_at, retries)) in &mut self.send_unacked {
            if now.saturating_duration_since(*sent_at) >= rto {
                if *retries >= MAX_ARQ_RETRIES {
                    self.exceeded_retries = true;
                    continue;
                }
                *sent_at = now;
                *retries = retries.saturating_add(1);
                out.push((seq, data.clone()));
            }
        }
        out
    }

    /// Inserts a received packet and returns contiguous in-order chunks plus `(ack_seq, sack_mask)`.
    pub fn on_rx(&mut self, seq: u32, payload: Vec<u8>) -> (Vec<Vec<u8>>, u32, u8) {
        let win_end = self.next_recv_seq.wrapping_add((self.window as u32) * 2);
        if (seq == self.next_recv_seq || seq_gt(seq, self.next_recv_seq)) && seq_gt(win_end, seq) {
            self.recv_ooo.entry(seq).or_insert(payload);
        }
        let mut ready = Vec::new();
        while let Some(chunk) = self.recv_ooo.remove(&self.next_recv_seq) {
            ready.push(chunk);
            self.next_recv_seq = self.next_recv_seq.wrapping_add(1);
        }
        let ack_seq = self.next_recv_seq.wrapping_sub(1);
        let mut sack_mask = 0u8;
        for i in 0..8u32 {
            if self.recv_ooo.contains_key(&ack_seq.wrapping_add(1 + i)) {
                sack_mask |= 1u8 << i;
            }
        }
        (ready, ack_seq, sack_mask)
    }

    pub fn has_in_flight(&self) -> bool {
        !self.send_unacked.is_empty()
    }
}
