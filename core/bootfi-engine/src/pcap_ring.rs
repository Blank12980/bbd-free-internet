//! Minimalist bounded ring-buffer L3 `.pcap` writer for `research` flavor & `dpi_lab`.
//!
//! Inspired by `zapret2`'s `zapret-pcap.lua`, emitting standard libpcap nanosecond format:
//! - Magic: `0xA1B23C4D` (big-endian nanosecond PCAP)
//! - Version: `2.4`
//! - Snaplen: `65535`
//! - LinkType: `101` (`0x65`, `DLT_RAW` — raw L3 IPv4/IPv6 packets without L2 Ethernet header)
//!
//! Disabled by default in production (`standard` flavor). Supports optional payload redaction
//! so only L3/L4 headers are retained when privacy-preserving diagnostics are requested.

use parking_lot::Mutex;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_MAX_PACKETS: usize = 256;
const DEFAULT_MAX_BYTES: usize = 512 * 1024;
const PCAP_GLOBAL_HEADER_BE_NSEC_RAW: [u8; 24] = [
    0xA1, 0xB2, 0x3C, 0x4D, // magic: big-endian nanosecond timestamps
    0x00, 0x02, // version_major = 2
    0x00, 0x04, // version_minor = 4
    0x00, 0x00, 0x00, 0x00, // thiszone = 0
    0x00, 0x00, 0x00, 0x00, // sigfigs = 0
    0x00, 0x00, 0xFF, 0xFF, // snaplen = 65535
    0x00, 0x00, 0x00, 0x65, // network = 101 (DLT_RAW, L3 packets without L2)
];

#[derive(Debug, Clone)]
struct CapturedFrame {
    ts_sec: u32,
    ts_nsec: u32,
    orig_len: u32,
    data: Vec<u8>,
}

/// Bounded in-memory L3 `.pcap` ring buffer.
#[derive(Debug)]
pub struct PcapRingBuffer {
    enabled: bool,
    redact_payload: bool,
    max_packets: usize,
    max_bytes: usize,
    inner: Mutex<PcapRingInner>,
}

#[derive(Debug, Default)]
struct PcapRingInner {
    frames: VecDeque<CapturedFrame>,
    total_bytes: usize,
}

impl Default for PcapRingBuffer {
    fn default() -> Self {
        Self::new(false, true, DEFAULT_MAX_PACKETS, DEFAULT_MAX_BYTES)
    }
}

impl PcapRingBuffer {
    pub fn new(enabled: bool, redact_payload: bool, max_packets: usize, max_bytes: usize) -> Self {
        Self {
            enabled,
            redact_payload,
            max_packets: max_packets.max(16),
            max_bytes: max_bytes.max(16 * 1024),
            inner: Mutex::new(PcapRingInner::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Records a raw L3 IPv4/IPv6 packet if capture is enabled.
    pub fn record_l3_packet(&self, pkt: &[u8]) {
        if !self.enabled || pkt.is_empty() {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = u32::try_from(now.as_secs()).unwrap_or(u32::MAX);
        let ts_nsec = now.subsec_nanos();
        self.record_l3_packet_at(pkt, ts_sec, ts_nsec);
    }

    /// Deterministic timestamp variant (used by `dpi_lab` and unit tests).
    pub fn record_l3_packet_at(&self, pkt: &[u8], ts_sec: u32, ts_nsec: u32) {
        if !self.enabled || pkt.is_empty() {
            return;
        }
        let orig_len = u32::try_from(pkt.len().min(65_535)).unwrap_or(65_535);
        let slice = if self.redact_payload {
            let keep = l3_l4_header_len(pkt).min(pkt.len());
            &pkt[..keep]
        } else {
            &pkt[..pkt.len().min(65_535)]
        };
        let slice = &slice[..slice.len().min(self.max_bytes)];
        let frame = CapturedFrame {
            ts_sec,
            ts_nsec,
            orig_len,
            data: slice.to_vec(),
        };

        let mut guard = self.inner.lock();
        while guard.frames.len() >= self.max_packets
            || guard.total_bytes.saturating_add(frame.data.len()) > self.max_bytes
        {
            if let Some(evicted) = guard.frames.pop_front() {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.data.len());
            } else {
                break;
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(frame.data.len());
        guard.frames.push_back(frame);
    }

    /// Serializes the ring buffer into a complete standard `.pcap` binary ready for Wireshark.
    pub fn export_pcap_bytes(&self) -> Vec<u8> {
        let guard = self.inner.lock();
        let cap = 24 + guard.frames.len() * 16 + guard.total_bytes;
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&PCAP_GLOBAL_HEADER_BE_NSEC_RAW);
        for f in &guard.frames {
            let incl_len = u32::try_from(f.data.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&f.ts_sec.to_be_bytes());
            out.extend_from_slice(&f.ts_nsec.to_be_bytes());
            out.extend_from_slice(&incl_len.to_be_bytes());
            out.extend_from_slice(&f.orig_len.to_be_bytes());
            out.extend_from_slice(&f.data);
        }
        out
    }

    pub fn packet_count(&self) -> usize {
        self.inner.lock().frames.len()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock();
        guard.frames.clear();
        guard.total_bytes = 0;
    }
}

/// Computes the byte length of L3 + L4 headers (IPv4/IPv6 + TCP/UDP) for payload redaction.
fn l3_l4_header_len(pkt: &[u8]) -> usize {
    if pkt.is_empty() {
        return 0;
    }
    let version = pkt[0] >> 4;
    let (l3_len, proto) = match version {
        4 if pkt.len() >= 20 => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if ihl < 20 || ihl > pkt.len() {
                return pkt.len().min(20);
            }
            let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            if frag_off != 0 {
                return ihl;
            }
            (ihl, pkt[9])
        }
        6 if pkt.len() >= 40 => {
            let mut offset = 40usize;
            let mut proto = pkt[6];
            for _ in 0..8 {
                match proto {
                    0 | 43 | 60 => {
                        if offset + 8 > pkt.len() {
                            return offset;
                        }
                        let next = pkt[offset];
                        let ext_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                        offset = offset.saturating_add(ext_len);
                        if offset > pkt.len() {
                            return pkt.len();
                        }
                        proto = next;
                    }
                    44 => {
                        if offset + 8 > pkt.len() {
                            return offset;
                        }
                        let next = pkt[offset];
                        let frag_off_flags = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                        offset += 8;
                        proto = next;
                        if (frag_off_flags & 0xfff8) != 0 {
                            return offset;
                        }
                    }
                    _ => break,
                }
            }
            (offset, proto)
        }
        _ => return pkt.len().min(40),
    };
    let l4_len = match proto {
        6 => {
            // TCP: redact at most the fixed 20-byte header so a spoofed `data_off` cannot leak payload bytes.
            20
        }
        17 => 8, // UDP
        _ => 0,
    };
    (l3_len + l4_len).min(pkt.len())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut pkt = vec![0u8; 28 + payload.len()];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn writes_valid_nanosecond_raw_pcap_and_evicts_ring() {
        let ring = PcapRingBuffer::new(true, false, 16, 64 * 1024);
        for i in 0u32..20 {
            let pkt = sample_ipv4_udp_packet(&[i as u8; 10]);
            ring.record_l3_packet_at(&pkt, 1_700_000_000 + i, 123_456);
        }
        assert_eq!(ring.packet_count(), 16);
        let bytes = ring.export_pcap_bytes();
        assert_eq!(&bytes[..4], &[0xA1, 0xB2, 0x3C, 0x4D]);
        assert_eq!(&bytes[20..24], &[0x00, 0x00, 0x00, 0x65]); // DLT_RAW = 101
                                                               // 24 global header + 16 * (16 pkt header + 38 bytes)
        assert_eq!(bytes.len(), 24 + 16 * (16 + 38));
    }

    #[test]
    fn redacts_payload_preserving_l3_l4_headers_and_orig_len() {
        let ring = PcapRingBuffer::new(true, true, 16, 64 * 1024);
        let pkt = sample_ipv4_udp_packet(b"SECRET_USER_PAYLOAD_DO_NOT_LEAK");
        ring.record_l3_packet_at(&pkt, 1_700_000_001, 500);
        let bytes = ring.export_pcap_bytes();
        // incl_len = 28 (20 IPv4 + 8 UDP), orig_len = 28 + 31 = 59
        let incl_len = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        let orig_len = u32::from_be_bytes(bytes[36..40].try_into().unwrap());
        assert_eq!(incl_len, 28);
        assert_eq!(orig_len, pkt.len() as u32);
        assert!(!bytes.windows(6).any(|w| w == b"SECRET"));
    }

    #[test]
    fn iter3_redacts_non_initial_ipv4_fragment_without_leaking_payload() {
        let payload = b"SECRET_TCP_BODY_MUST_BE_REDACTED";
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 20 + payload.len()];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes()); // frag_off = 1 (non-initial fragment)
        pkt[9] = 6; // TCP
        pkt[20..].copy_from_slice(payload);

        let ring = PcapRingBuffer::new(true, true, 16, 64 * 1024);
        ring.record_l3_packet_at(&pkt, 1_700_000_002, 100);
        let bytes = ring.export_pcap_bytes();
        let incl_len = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        let orig_len = u32::from_be_bytes(bytes[36..40].try_into().unwrap());
        assert_eq!(incl_len, 20);
        assert_eq!(orig_len, pkt.len() as u32);
        assert!(!bytes.windows(6).any(|w| w == b"SECRET"));
    }

    #[test]
    fn iter3_walks_ipv6_extension_headers_and_redacts_payload_preserving_l4_header() {
        // IPv6 (40) + Hop-by-Hop (8) + TCP (20) + payload
        let payload = b"SECRET_V6_PAYLOAD";
        let mut pkt = vec![0u8; 40 + 8 + 20 + payload.len()];
        pkt[0] = 0x60; // IPv6
        pkt[4..6].copy_from_slice(&((8 + 20 + payload.len()) as u16).to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        pkt[40] = 6; // next header = TCP
        pkt[41] = 0; // ext len = (0 + 1) * 8 = 8 bytes
        pkt[48 + 12] = 0x50; // TCP data offset = 5 (20 bytes)
        pkt[68..].copy_from_slice(payload);

        let ring = PcapRingBuffer::new(true, true, 16, 64 * 1024);
        ring.record_l3_packet_at(&pkt, 1_700_000_003, 200);
        let bytes = ring.export_pcap_bytes();
        let incl_len = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        assert_eq!(incl_len, 68);
        assert!(!bytes.windows(6).any(|w| w == b"SECRET"));

        // IPv6 (40) + non-initial Fragment (8) + payload
        let frag_payload = b"SECRET_FRAG_DATA_1234";
        let mut frag = vec![0u8; 40 + 8 + frag_payload.len()];
        frag[0] = 0x60;
        frag[4..6].copy_from_slice(&((8 + frag_payload.len()) as u16).to_be_bytes());
        frag[6] = 44; // Fragment header
        frag[40] = 6; // next header = TCP
        frag[42..44].copy_from_slice(&0x0008u16.to_be_bytes()); // offset = 1 (non-initial)
        frag[48..].copy_from_slice(frag_payload);

        let ring2 = PcapRingBuffer::new(true, true, 16, 64 * 1024);
        ring2.record_l3_packet_at(&frag, 1_700_000_004, 300);
        let bytes2 = ring2.export_pcap_bytes();
        let incl_len2 = u32::from_be_bytes(bytes2[32..36].try_into().unwrap());
        assert_eq!(incl_len2, 48);
        assert!(!bytes2.windows(6).any(|w| w == b"SECRET"));
    }

    #[test]
    fn disabled_empty_clear_and_edge_header_lengths() {
        let disabled = PcapRingBuffer::default();
        assert!(!disabled.is_enabled());
        disabled.record_l3_packet(&sample_ipv4_udp_packet(b"abc"));
        assert_eq!(disabled.packet_count(), 0);

        let ring = PcapRingBuffer::new(true, true, 4, 128);
        assert!(ring.is_enabled());
        ring.record_l3_packet(&sample_ipv4_udp_packet(b"abc"));
        assert_eq!(ring.packet_count(), 1);
        ring.clear();
        assert_eq!(ring.packet_count(), 0);
        // Header length edge cases: empty, invalid version, truncated IPv4 IHL, truncated IPv6 ext.
        assert_eq!(l3_l4_header_len(&[]), 0);
        assert_eq!(l3_l4_header_len(&[0x30; 5]), 5);
        assert_eq!(l3_l4_header_len(&[0x40; 24]), 20);
        let mut short_v6 = vec![0u8; 44];
        short_v6[0] = 0x60;
        short_v6[6] = 0; // Hop-by-Hop, but truncated < 48
        assert_eq!(l3_l4_header_len(&short_v6), 40);
        let mut short_frag6 = vec![0u8; 44];
        short_frag6[0] = 0x60;
        short_frag6[6] = 44; // Fragment header truncated
        assert_eq!(l3_l4_header_len(&short_frag6), 40);
    }
}
