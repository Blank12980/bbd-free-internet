//! Synthetic "TSPU-in-a-box" DPI lab and transport scorecard for reproducible local E2E testing.
//!
//! Covers three deterministic loopback profiles:
//! - `SignatureDpi`: blocks an unsplit TLS ClientHello whose first TCP read contains the target SNI.
//! - `BehavioralDpi`: stalls single uplink HTTP POST payloads above `16 KiB` and enforces rapid-burst
//!   handshake spacing (`> 3` handshakes within `400 ms`).
//! - `ThreeLockGauntlet`: combines Layer 1 (blocked direct IP), Layer 2 (unsplit outer relay SNI
//!   reset), and Layer 3 (origin geo-block `403 unsupported_country_region_territory`).

use bootfi_transport::{DesyncStrategy, HandshakePacer};
use std::time::{Duration, Instant};

use super::signature::*;

/// Verifies `HandshakePacer` prevents triggering a behavioral `>3 handshakes / 400 ms` freeze.
pub fn verify_behavioral_burst_pacer(host: &str) -> bool {
    let pacer = HandshakePacer::default();
    let t0 = Instant::now();
    let d1 = pacer.register_and_delay(host, t0);
    let d2 = pacer.register_and_delay(host, t0 + Duration::from_millis(50));
    let d3 = pacer.register_and_delay(host, t0 + Duration::from_millis(100));
    d1.is_zero() && d2.is_zero() && d3 >= Duration::from_millis(300)
}

/// Deterministic lossy & reordering UDP pipe simulator for loopback transport testing.
#[derive(Debug)]
pub struct LossyUdpPipe {
    loss_pct: u8,
    reorder_window: usize,
    seq: u64,
    buffer: Vec<Vec<u8>>,
}

impl LossyUdpPipe {
    pub fn new(loss_pct: u8, reorder_window: usize) -> Self {
        Self {
            loss_pct: loss_pct.min(95),
            reorder_window: reorder_window.max(1),
            seq: 0,
            buffer: Vec::new(),
        }
    }

    /// Feeds one datagram; returns packets emitted immediately (possibly reordered or dropped).
    pub fn push(&mut self, pkt: Vec<u8>) -> Vec<Vec<u8>> {
        self.seq = self.seq.wrapping_add(1);
        let bucket = (self.seq.wrapping_mul(37).wrapping_add(13)) % 100;
        if bucket < u64::from(self.loss_pct) {
            return Vec::new();
        }
        self.buffer.push(pkt);
        if self.buffer.len() >= self.reorder_window {
            let mut out = std::mem::take(&mut self.buffer);
            out.reverse();
            return out;
        }
        Vec::new()
    }

    /// Flushes any remaining buffered packets in reversed order.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.buffer);
        out.reverse();
        out
    }
}

/// Computes Shannon entropy in bits/byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Computes mean set bits (popcount) per byte (`0.0..=8.0`; uniform ciphertext is ~`4.0`).
pub fn mean_popcount(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let bits: u64 = data.iter().map(|b| u64::from(b.count_ones())).sum();
    bits as f64 / data.len() as f64
}

/// Exact Mann-Whitney U / ROC-AUC in `0.0..=1.0` measuring separability of positive vs negative scores.
/// A value near `0.5` indicates indistinguishable traffic; near `1.0` indicates trivially separable traffic.
pub fn ml_surrogate_auc(positive_scores: &[f64], negative_scores: &[f64]) -> f64 {
    if positive_scores.is_empty() || negative_scores.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for &p in positive_scores {
        for &n in negative_scores {
            if p > n {
                wins += 1.0;
            } else if (p - n).abs() < f64::EPSILON {
                wins += 0.5;
            }
        }
    }
    wins / (positive_scores.len() as f64 * negative_scores.len() as f64)
}

/// Simulates a strict CIDR/SNI whitelist: direct foreign IPs drop while allowed-SNI relay passes.
pub async fn run_strict_whitelist_scorecard(use_relay_via_clean_sni: bool) -> TransportScorecard {
    let label = if use_relay_via_clean_sni {
        "strict_whitelist_clean_sni_relay"
    } else {
        "strict_whitelist_direct_foreign_ip"
    };
    let started = Instant::now();
    if !use_relay_via_clean_sni {
        return compute_scorecard(
            label,
            DpiProfile::StrictWhitelist,
            false,
            false,
            (1024, 0),
            (started.elapsed(), started.elapsed()),
            "dropped_non_whitelisted_ip",
        );
    }
    let card =
        run_signature_dpi_trial("allowlisted.cdn.example", Some(DesyncStrategy::EarlyTwoOob)).await;
    compute_scorecard(
        label,
        DpiProfile::StrictWhitelist,
        card.unlocked,
        card.unlocked,
        (card.payload_bytes, card.wire_bytes),
        (
            started.elapsed(),
            Duration::from_millis(u64::from(card.ttfb_ms)),
        ),
        if card.unlocked {
            "strict_whitelist_relay_unlocked"
        } else {
            "strict_whitelist_relay_blocked"
        },
    )
}

/// Serializes `TelemetryEventV2` episodes into NDJSON/JSONL for direct ingestion into Colab training.
pub fn export_telemetry_v2_jsonl(events: &[bootfi_model::TelemetryEventV2]) -> String {
    let mut out = String::new();
    for ev in events {
        if let Ok(line) = serde_json::to_string(ev) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Exports a slice of synthetic L3 packets captured in `dpi_lab` into standard Wireshark `.pcap`
/// bytes (`DLT_RAW`, nanosecond timestamps) for offline analysis.
pub fn export_lab_packets_to_pcap(packets: &[Vec<u8>], redact_payload: bool) -> Vec<u8> {
    let ring = bootfi_engine::PcapRingBuffer::new(
        true,
        redact_payload,
        packets.len().max(16),
        4 * 1024 * 1024,
    );
    for (idx, pkt) in packets.iter().enumerate() {
        ring.record_l3_packet_at(pkt, 1_700_000_000 + (idx as u32), 0);
    }
    ring.export_pcap_bytes()
}

/// Evaluates a `PacketFilter` Rust/WASM plugin against `SignatureDpi` stealth metrics.
pub fn run_plugin_packet_filter_lab_trial(
    plugin: &dyn bootfi_plugin_api::BootfiPlugin,
    host: &str,
    sample_payloads: &[Vec<u8>],
) -> (bool, f64, f64) {
    let mut encoded_samples: Vec<Vec<u8>> = Vec::with_capacity(sample_payloads.len());
    let mut roundtrip_ok = true;
    for (idx, payload) in sample_payloads.iter().enumerate() {
        let meta = bootfi_plugin_api::PacketMeta {
            direction: bootfi_plugin_api::PacketDirection::Outbound,
            proto: bootfi_plugin_api::PacketProto::Udp,
            layer: bootfi_plugin_api::PacketLayer::UdpDatagram,
            host: Some(host.to_string()),
            dst_ip: "203.0.113.10".to_string(),
            dst_port: 443,
            node_id: Some("plugin_lab".to_string()),
            app_package: None,
            packet_index: idx as u64,
        };
        let encoded = match plugin.filter_packet_outbound(&meta, payload) {
            Ok(bootfi_plugin_api::PacketAction::Modified(b)) => b,
            Ok(bootfi_plugin_api::PacketAction::PassThrough) => payload.clone(),
            _ => {
                roundtrip_ok = false;
                break;
            }
        };
        let decoded = match plugin.filter_packet_inbound(&meta, &encoded) {
            Ok(bootfi_plugin_api::PacketAction::Modified(b)) => b,
            Ok(bootfi_plugin_api::PacketAction::PassThrough) => encoded.clone(),
            _ => {
                roundtrip_ok = false;
                break;
            }
        };
        if decoded != *payload {
            roundtrip_ok = false;
        }
        encoded_samples.push(encoded);
    }
    let flat: Vec<u8> = encoded_samples
        .iter()
        .flat_map(|v| v.iter().copied())
        .collect();
    let entropy = shannon_entropy(&flat);
    let popcount = mean_popcount(&flat);
    (roundtrip_ok, entropy, popcount)
}
