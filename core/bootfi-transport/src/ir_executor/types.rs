//! Strategy IR v1 compiler and non-root execution engine over `local_compat` & `socket` primitives.
//!
//! Shared by both production `BootfiSession` / diagnostics and the loopback `dpi_lab` simulator
//! to guarantee Sim-to-Real parity.

use crate::local_compat::{
    find_tls_sni_bounds, split_http_host_request, tls_client_hello_expected_len,
};
use crate::socket::SocketTcpInfoSnapshot;
use bootfi_model::{IrAnchor, IrProtocolContext, IrTrigger, RuntimeCaps, StrategyIr};
use std::time::Duration;

/// Runtime context passed into the Strategy IR compiler and executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrExecutionContext {
    pub caps: RuntimeCaps,
    pub protocol: IrProtocolContext,
    pub estimated_hops: Option<u8>,
    pub attempt_seed: u64,
    pub dst_port: Option<u16>,
    /// Observed TCP retransmission count on the flow (used by `IrTrigger::OnRetransmit`).
    pub retrans_count: u32,
    /// Failover/retry attempt index (0 = initial attempt, >=1 = retries; used by `IrTrigger::OnRetryAttempt`).
    pub attempt_index: u8,
    /// 1-based outbound packet sequence number (used by `IrTrigger::OutPacketRange`).
    pub out_packet_index: u16,
}

impl Default for IrExecutionContext {
    fn default() -> Self {
        Self {
            caps: RuntimeCaps::ANDROID_NON_ROOT,
            protocol: IrProtocolContext::Tls,
            estimated_hops: None,
            attempt_seed: 0,
            dst_port: None,
            retrans_count: 0,
            attempt_index: 0,
            out_packet_index: 1,
        }
    }
}

/// Evaluates whether a `StrategyIr` trigger predicate matches the current runtime context.
/// When `false`, the executor falls back to a clean passthrough without mutating innocent traffic.
pub fn should_trigger_ir(ir: &StrategyIr, ctx: &IrExecutionContext) -> bool {
    match ir.trigger {
        IrTrigger::DirectNoop => false,
        IrTrigger::OnRetransmit => {
            let threshold = u32::from(ir.trigger_arg.unwrap_or(1).max(1));
            ctx.retrans_count >= threshold
        }
        IrTrigger::OnRetryAttempt => {
            let threshold = ir.trigger_arg.unwrap_or(1).max(1);
            u16::from(ctx.attempt_index) >= threshold
        }
        IrTrigger::OutPacketRange => {
            let Some(arg) = ir.trigger_arg else {
                return false;
            };
            let (start, end) = bootfi_model::decode_out_packet_range(arg);
            let idx = ctx.out_packet_index;
            idx >= u16::from(start) && (end == 0 || idx <= u16::from(end))
        }
        _ => true,
    }
}

/// Pre-connect socket and session hints compiled from Strategy IR v1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IrPreconnectPlan {
    pub tcp_window_clamp: Option<u32>,
    pub window_restore_after_kb: Option<u16>,
    pub tcp_mss: Option<u16>,
    pub edge_pool_hint: Option<(u8, u8)>,
    pub dns_mode_hint: Option<(u8, u8)>,
    pub handshake_pace_ms: Option<u16>,
    pub post_handshake_chunk_cap_kb: Option<u8>,
    pub post_handshake_chunk_pace_ms: Option<u8>,
}

/// Single L4 TCP wire chunk scheduled by the IR compiler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrWireChunk {
    pub data: Vec<u8>,
    pub oob_byte: Option<u8>,
    pub ttl: Option<u32>,
    pub use_fake_sendfile: Option<(u8, u8)>,
    pub pause_after: Duration,
}

/// Complete validated execution plan for a `StrategyIr` program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrExecutionPlan {
    pub canonical_ir: String,
    pub preconnect: IrPreconnectPlan,
    pub chunks: Vec<IrWireChunk>,
    pub fake_decoys: Vec<(u8, u8)>,
    pub quic_block_fallback: bool,
    pub quic_fake_init: Option<(u8, u8, u16)>,
    pub quic_crypto_frag: Option<(u16, bool)>,
    pub quic_pad_target: Option<(u16, bool)>,
}

/// Execution telemetry returned after running a Strategy IR program on a live socket.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IrExecutionMetrics {
    pub canonical_ir: String,
    pub wire_bytes_written: usize,
    pub chunk_count: usize,
    pub tcp_info: Option<SocketTcpInfoSnapshot>,
}

/// Resolves an `IrAnchor` + signed delta into a byte cut position inside `buf`.
pub fn resolve_ir_anchor_offset(buf: &[u8], anchor: IrAnchor, delta_raw: u8, seed: u64) -> usize {
    if buf.len() <= 1 {
        return buf.len();
    }
    let delta = delta_raw as i8;
    let base: isize = match anchor {
        IrAnchor::Abs => isize::from(delta_raw.clamp(1, 127)),
        IrAnchor::SniStart | IrAnchor::SniMid | IrAnchor::SniEnd => {
            if let Some(exp) = tls_client_hello_expected_len(buf) {
                let end = exp.min(buf.len());
                if end > 5 {
                    if let Some((sni_s, sni_m, sni_e)) = find_tls_sni_bounds(&buf[5..end]) {
                        let off = match anchor {
                            IrAnchor::SniStart => 5 + sni_s,
                            IrAnchor::SniMid => 5 + sni_m,
                            IrAnchor::SniEnd => 5 + sni_e,
                            _ => 5 + sni_m,
                        };
                        (off as isize) + isize::from(delta)
                    } else {
                        ((buf.len() / 2) as isize) + isize::from(delta)
                    }
                } else {
                    1
                }
            } else {
                ((buf.len() / 2) as isize) + isize::from(delta)
            }
        }
        IrAnchor::HostStart | IrAnchor::HostMid => {
            if let Some((a, _)) = split_http_host_request(buf, false) {
                let off = if anchor == IrAnchor::HostStart {
                    a.len().saturating_sub(2)
                } else {
                    a.len()
                };
                (off as isize) + isize::from(delta)
            } else {
                ((buf.len() / 2) as isize) + isize::from(delta)
            }
        }
        IrAnchor::TlsExt => {
            let off = tls_client_hello_expected_len(buf)
                .map(|exp| (exp / 2).max(48))
                .unwrap_or(buf.len() / 2);
            (off as isize) + isize::from(delta)
        }
        IrAnchor::MidPayload => ((buf.len() / 2) as isize) + isize::from(delta),
        IrAnchor::RandRange => {
            let upper = usize::from(delta_raw.clamp(2, 64)).min(buf.len().saturating_sub(1));
            let pick = 1 + ((seed as usize).wrapping_mul(31).wrapping_add(7) % upper.max(1));
            pick as isize
        }
    };
    let clamped = base.clamp(1, (buf.len() - 1) as isize);
    clamped as usize
}

/// Applies `TlsRecVerFuzz` to the legacy version field of leading TLS records.
pub(super) fn apply_tls_rec_ver_fuzz(buf: &mut [u8], ver_code: u8) {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
        return;
    }
    let minor = match ver_code & 0x03 {
        0 => 0x01,
        1 => 0x02,
        2 => 0x04,
        _ => 0x00,
    };
    buf[2] = minor;
}

/// Applies RFC 7685 TLS ClientHello padding extension (`0x0015`) when `buf` is a single intact
/// TLS ClientHello record so SNI can be pushed beyond a single MSS segment without corrupting TLS.
pub(super) fn apply_tls_sni_padding(buf: &[u8], pad_blocks: u8) -> Vec<u8> {
    let pad_len = usize::from(pad_blocks).saturating_mul(16).min(1536);
    if pad_len == 0 || buf.len() < 48 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
        return buf.to_vec();
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + rec_len != buf.len() || rec_len + pad_len + 4 > 16_384 {
        return buf.to_vec();
    }
    let hs_len =
        ((usize::from(buf[6]) << 16) | (usize::from(buf[7]) << 8) | usize::from(buf[8])) + 4;
    if hs_len != rec_len {
        return buf.to_vec();
    }
    let mut pos = 43usize;
    if pos >= buf.len() {
        return buf.to_vec();
    }
    let sid_len = usize::from(buf[pos]);
    pos = pos.saturating_add(1 + sid_len);
    if pos + 2 > buf.len() {
        return buf.to_vec();
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.saturating_add(2 + cs_len);
    if pos + 1 > buf.len() {
        return buf.to_vec();
    }
    let comp_len = usize::from(buf[pos]);
    pos = pos.saturating_add(1 + comp_len);
    if pos + 2 > buf.len() {
        return buf.to_vec();
    }
    let exts_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    if pos + 2 + exts_len != buf.len() {
        return buf.to_vec();
    }

    // Refuse to inject duplicate padding (0x0015) or append after pre_shared_key (0x0029).
    let mut ext_pos = pos + 2;
    while ext_pos + 4 <= buf.len() {
        let ext_type = u16::from_be_bytes([buf[ext_pos], buf[ext_pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[ext_pos + 2], buf[ext_pos + 3]]) as usize;
        if ext_type == 0x0015 || ext_type == 0x0029 {
            return buf.to_vec();
        }
        ext_pos = ext_pos.saturating_add(4 + ext_len);
    }
    if ext_pos != buf.len() {
        return buf.to_vec();
    }

    let added = 4 + pad_len;
    let new_rec_len = (rec_len + added) as u16;
    let new_hs_body = (rec_len - 4 + added) as u32;
    let new_exts_len = (exts_len + added) as u16;

    let mut out = Vec::with_capacity(buf.len() + added);
    out.extend_from_slice(buf);
    out[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
    out[6] = ((new_hs_body >> 16) & 0xFF) as u8;
    out[7] = ((new_hs_body >> 8) & 0xFF) as u8;
    out[8] = (new_hs_body & 0xFF) as u8;
    out[pos..pos + 2].copy_from_slice(&new_exts_len.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x15]);
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    out.resize(out.len() + pad_len, 0x00);
    out
}

pub(super) fn resolve_ir_anchor_offset_multi(
    working: &[u8],
    l7_segments: Option<&[Vec<u8>]>,
    anchor: IrAnchor,
    delta_raw: u8,
    seed: u64,
) -> usize {
    if matches!(
        anchor,
        IrAnchor::SniStart | IrAnchor::SniMid | IrAnchor::SniEnd
    ) {
        if let Some(segs) = l7_segments {
            let mut joined = Vec::new();
            let mut ranges: Vec<(usize, usize, usize)> = Vec::with_capacity(segs.len());
            let mut wire_pos = 0usize;
            let mut payload_pos = 0usize;
            let mut all_tls = !segs.is_empty();
            for seg in segs {
                if seg.len() < 5 || seg[0] != 0x16 || seg[1] != 0x03 {
                    all_tls = false;
                    break;
                }
                let rec_len = u16::from_be_bytes([seg[3], seg[4]]) as usize;
                if 5 + rec_len > seg.len() {
                    all_tls = false;
                    break;
                }
                let p_start = payload_pos;
                let p_end = payload_pos + rec_len;
                joined.extend_from_slice(&seg[5..5 + rec_len]);
                ranges.push((p_start, p_end, wire_pos + 5));
                payload_pos = p_end;
                wire_pos += seg.len();
            }
            if all_tls && working.len() > 1 {
                if let Some((sni_s, sni_m, sni_e)) = find_tls_sni_bounds(&joined) {
                    let target_p = match anchor {
                        IrAnchor::SniStart => sni_s,
                        IrAnchor::SniMid => sni_m,
                        IrAnchor::SniEnd => sni_e,
                        _ => sni_m,
                    };
                    let mut mapped_wire: Option<usize> = None;
                    for (p_start, p_end, w_payload_start) in ranges {
                        if target_p >= p_start && (target_p < p_end || p_end == payload_pos) {
                            mapped_wire = Some(w_payload_start + (target_p - p_start));
                            break;
                        }
                    }
                    if let Some(w_off) = mapped_wire {
                        let delta = delta_raw as i8;
                        let clamped = ((w_off as isize) + isize::from(delta))
                            .clamp(1, (working.len() - 1) as isize);
                        return clamped as usize;
                    }
                }
            }
        }
    }
    resolve_ir_anchor_offset(working, anchor, delta_raw, seed)
}
