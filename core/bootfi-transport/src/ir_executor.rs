//! Strategy IR v1 compiler and non-root execution engine over `local_compat` & `socket` primitives.
//!
//! Shared by both production `BootfiSession` / diagnostics and the loopback `dpi_lab` simulator
//! to guarantee Sim-to-Real parity.

use crate::local_compat::{
    build_http_host_micro_chunks, build_quic_v2_upgrade_decoy, build_sni_micro_ladder_chunks,
    find_tls_sni_bounds, is_loopback_ip, is_whatsapp_noise_handshake, restore_tcp_ttl,
    restore_udp_ttl, send_fake_chunk_async, send_tcp_oob, set_tcp_ttl, set_udp_ttl,
    split_http_host_request, split_tls_client_hello_record_at, tls_client_hello_expected_len,
    FakeMemfdState, FakePayloadKind,
};
use crate::socket::{read_tcp_info, SocketTcpInfoSnapshot};
use bootfi_model::{
    decode_delay_ms, decode_fake_decoy_params, decode_multi_split_chunks,
    decode_window_clamp_bytes, resolve_decoy_ttl, validate_strategy_ir, IrAnchor, IrOp, IrOpcode,
    IrProtocolContext, IrTrigger, IrValidationError, RuntimeCaps, StrategyIr, MAX_IR_OPS,
    MAX_TOTAL_DELAY_MS, MAX_TOTAL_FAKE_DECOY_REPEATS, SAFE_FALLBACK_DECOY_TTL,
};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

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
fn apply_tls_rec_ver_fuzz(buf: &mut [u8], ver_code: u8) {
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
fn apply_tls_sni_padding(buf: &[u8], pad_blocks: u8) -> Vec<u8> {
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

fn resolve_ir_anchor_offset_multi(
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

fn ir_phase3_tier(opcode: IrOpcode) -> u8 {
    match opcode {
        IrOpcode::MultiSplit => 0,
        IrOpcode::Split => 1,
        IrOpcode::Oob => 2,
        IrOpcode::Disorder => 3,
        IrOpcode::FakeDecoy => 4,
        _ => 5,
    }
}

/// Validates and compiles a `StrategyIr` into a deterministic phased execution plan.
pub fn compile_strategy_ir(
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> Result<IrExecutionPlan, IrValidationError> {
    let effective_proto = if ctx.dst_port == Some(5222) || is_whatsapp_noise_handshake(payload) {
        IrProtocolContext::BinaryNoise
    } else {
        ctx.protocol
    };
    validate_strategy_ir(ir, ctx.caps, effective_proto)?;

    let canonical_ir = ir.to_canonical_str()?;
    if !should_trigger_ir(ir, ctx) {
        return Ok(IrExecutionPlan {
            canonical_ir,
            preconnect: IrPreconnectPlan::default(),
            chunks: if payload.is_empty() {
                Vec::new()
            } else {
                vec![IrWireChunk {
                    data: payload.to_vec(),
                    oob_byte: None,
                    ttl: None,
                    use_fake_sendfile: None,
                    pause_after: Duration::ZERO,
                }]
            },
            fake_decoys: Vec::new(),
            quic_block_fallback: false,
            quic_fake_init: None,
            quic_crypto_frag: None,
            quic_pad_target: None,
        });
    }

    let mut preconnect = IrPreconnectPlan::default();
    let mut fake_decoys: Vec<(u8, u8)> = Vec::new();
    let mut quic_block_fallback = false;
    let mut quic_fake_init = None;
    let mut quic_crypto_frag = None;
    let mut quic_pad_target = None;

    // Phase 1: Pre-connect options & QUIC metadata.
    for op in &ir.ops {
        match op.opcode {
            IrOpcode::WindowClamp => {
                let clamp_bytes = decode_window_clamp_bytes(*op).clamp(1024, 16_384);
                preconnect.tcp_window_clamp = Some(clamp_bytes);
                if op.arg1 > 0 {
                    preconnect.window_restore_after_kb = Some(u16::from(op.arg1));
                }
            }
            IrOpcode::MssClamp => {
                let mss = (u16::from(op.arg0) * 8).clamp(88, 1460);
                preconnect.tcp_mss = Some(mss);
            }
            IrOpcode::EdgePoolHint => {
                preconnect.edge_pool_hint = Some((op.arg0, op.arg1));
            }
            IrOpcode::DnsMode => {
                preconnect.dns_mode_hint = Some((op.arg0, op.arg1));
            }
            IrOpcode::HandshakePace => {
                preconnect.handshake_pace_ms = Some(u16::from(op.arg0.clamp(1, 50)) * 10);
            }
            IrOpcode::TcpChunkCap => {
                preconnect.post_handshake_chunk_cap_kb = Some(op.arg0.clamp(1, 16));
                preconnect.post_handshake_chunk_pace_ms = Some(op.arg1.min(50));
            }
            IrOpcode::QuicBlockFallback => {
                quic_block_fallback = true;
            }
            IrOpcode::QuicFakeInit => {
                let repeats = ((op.arg0 >> 4) & 0x0F).clamp(1, 4);
                let raw_ttl = op.arg0 & 0x0F;
                let ttl = if raw_ttl == 0 {
                    resolve_decoy_ttl(Some(2), ctx.estimated_hops, None)
                } else {
                    resolve_decoy_ttl(None, ctx.estimated_hops, Some(raw_ttl))
                };
                let pad_bytes = u16::from(op.arg1).saturating_mul(16);
                quic_fake_init = Some((repeats, ttl, pad_bytes));
            }
            IrOpcode::QuicCryptoFrag => {
                let split_bytes = u16::from(op.arg0.max(8)).saturating_mul(8);
                let out_of_order = (op.arg1 & 0x01) != 0;
                quic_crypto_frag = Some((split_bytes, out_of_order));
            }
            IrOpcode::QuicPad => {
                let target = u16::from(op.arg0.clamp(75, 92)).saturating_mul(16);
                let v2_hint = (op.arg1 & 0x01) != 0;
                quic_pad_target = Some((target, v2_hint));
            }
            _ => {}
        }
    }

    if payload.is_empty() {
        return Ok(IrExecutionPlan {
            canonical_ir,
            preconnect,
            chunks: Vec::new(),
            fake_decoys,
            quic_block_fallback,
            quic_fake_init,
            quic_crypto_frag,
            quic_pad_target,
        });
    }

    // Phase 2: L7 transforms (strictly prior to L4 TCP segmentation).
    let mut working = payload.to_vec();
    let mut l7_segments: Option<Vec<Vec<u8>>> = None;

    for op in &ir.ops {
        match op.opcode {
            IrOpcode::SniPadding => {
                // Wire-level handshake mutation changes ClientHello transcript hash;
                // only permitted when caller explicitly opts out of preserving TLS transcript.
                if !ir.flags.preserve_tls_transcript {
                    working = apply_tls_sni_padding(&working, op.arg0);
                }
            }
            IrOpcode::TlsRecVerFuzz => {
                apply_tls_rec_ver_fuzz(&mut working, op.arg0);
                if let Some(ref mut segs) = l7_segments {
                    for seg in segs.iter_mut() {
                        apply_tls_rec_ver_fuzz(seg, op.arg0);
                    }
                }
            }
            IrOpcode::TlsRecSplit => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniMid);
                let wire_off =
                    resolve_ir_anchor_offset(&working, anchor, op.arg1, ctx.attempt_seed);
                let payload_off = wire_off.saturating_sub(5).max(2);
                if let Some((r1, r2)) = split_tls_client_hello_record_at(&working, payload_off) {
                    let mut combined = Vec::with_capacity(r1.len() + r2.len());
                    combined.extend_from_slice(&r1);
                    combined.extend_from_slice(&r2);
                    working = combined;
                    l7_segments = Some(vec![r1, r2]);
                }
            }
            IrOpcode::HttpMangle => {
                let mix_case = (op.arg0 & 0x02) != 0;
                if let Some((a, b)) = split_http_host_request(&working, mix_case) {
                    let mut combined = Vec::with_capacity(a.len() + b.len());
                    combined.extend_from_slice(&a);
                    combined.extend_from_slice(&b);
                    working = combined;
                    l7_segments = Some(if (op.arg0 & 0x01) != 0 {
                        build_http_host_micro_chunks(&working).unwrap_or_else(|| vec![a, b])
                    } else {
                        vec![a, b]
                    });
                }
            }
            _ => {}
        }
    }

    // Phase 3: L4 TCP segmentation, OOB, Disorder, FakeDecoy, and DelayMs.
    let mut ordered_ops: Vec<IrOp> = ir.ops.clone();
    ordered_ops.sort_by_key(|op| ir_phase3_tier(op.opcode));
    let mut chunks: Vec<IrWireChunk> = match l7_segments.as_deref() {
        Some(segs) => segs
            .iter()
            .filter(|s| !s.is_empty())
            .map(|data| IrWireChunk {
                data: data.clone(),
                oob_byte: None,
                ttl: None,
                use_fake_sendfile: None,
                pause_after: Duration::ZERO,
            })
            .collect(),
        None => vec![IrWireChunk {
            data: working.clone(),
            oob_byte: None,
            ttl: None,
            use_fake_sendfile: None,
            pause_after: Duration::ZERO,
        }],
    };

    let mut total_delay_used_ms: u16 = 0;

    for op in ordered_ops {
        match op.opcode {
            IrOpcode::Split => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniMid);
                if chunks.len() == 1 {
                    let cut = resolve_ir_anchor_offset(
                        &chunks[0].data,
                        anchor,
                        op.arg1,
                        ctx.attempt_seed,
                    );
                    if cut > 0 && cut < chunks[0].data.len() {
                        let tail = chunks[0].data.split_off(cut);
                        chunks.push(IrWireChunk {
                            data: tail,
                            oob_byte: None,
                            ttl: None,
                            use_fake_sendfile: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                } else {
                    let abs_cut = resolve_ir_anchor_offset_multi(
                        &working,
                        l7_segments.as_deref(),
                        anchor,
                        op.arg1,
                        ctx.attempt_seed,
                    );
                    let mut acc = 0usize;
                    let mut target_idx = None;
                    let mut local_cut = 0usize;
                    for (idx, c) in chunks.iter().enumerate() {
                        let next_acc = acc.saturating_add(c.data.len());
                        if abs_cut < next_acc || idx + 1 == chunks.len() {
                            target_idx = Some(idx);
                            local_cut = abs_cut.saturating_sub(acc);
                            break;
                        }
                        acc = next_acc;
                    }
                    if let Some(idx) = target_idx {
                        if let Some(chunk) = chunks.get_mut(idx) {
                            if local_cut > 0
                                && local_cut < chunk.data.len()
                                && chunk.oob_byte.is_none()
                            {
                                let tail = chunk.data.split_off(local_cut);
                                chunks.insert(
                                    idx + 1,
                                    IrWireChunk {
                                        data: tail,
                                        oob_byte: None,
                                        ttl: None,
                                        use_fake_sendfile: None,
                                        pause_after: Duration::ZERO,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            IrOpcode::MultiSplit => {
                let mode = op.arg0 & 0x03;
                let max_chunks = usize::from(decode_multi_split_chunks(op));
                let raw_pieces: Vec<Vec<u8>> = if mode == 3 {
                    build_sni_micro_ladder_chunks(&working)
                        .unwrap_or_else(|| split_uniform(&working, max_chunks))
                } else {
                    let step = match mode {
                        0 => 8,
                        1 => 16,
                        _ => (working.len() / max_chunks).max(4),
                    };
                    let mut out = Vec::new();
                    let mut offset = 0usize;
                    while offset < working.len() && out.len() + 1 < max_chunks {
                        let end = (offset + step).min(working.len());
                        out.push(working[offset..end].to_vec());
                        offset = end;
                    }
                    if offset < working.len() {
                        out.push(working[offset..].to_vec());
                    }
                    out
                };
                chunks = raw_pieces
                    .into_iter()
                    .filter(|p| !p.is_empty())
                    .map(|data| IrWireChunk {
                        data,
                        oob_byte: None,
                        ttl: None,
                        use_fake_sendfile: None,
                        pause_after: Duration::ZERO,
                    })
                    .collect();
            }
            IrOpcode::Oob => {
                let anchor = IrAnchor::from_byte(op.arg0).unwrap_or(IrAnchor::SniStart);
                let oob_byte = op.arg1;
                let abs_cut = resolve_ir_anchor_offset_multi(
                    &working,
                    l7_segments.as_deref(),
                    anchor,
                    0,
                    ctx.attempt_seed,
                );
                // Locate the chunk spanning `abs_cut` so prior `Split` ops never cause OOB to miss SNI.
                let mut acc = 0usize;
                let mut target_idx = 0usize;
                let mut local_cut = 0usize;
                for (idx, c) in chunks.iter().enumerate() {
                    let next_acc = acc.saturating_add(c.data.len());
                    if abs_cut <= next_acc || idx + 1 == chunks.len() {
                        target_idx = idx;
                        local_cut = abs_cut.saturating_sub(acc);
                        break;
                    }
                    acc = next_acc;
                }
                if chunks
                    .get(target_idx)
                    .is_some_and(|c| c.use_fake_sendfile.is_some())
                {
                    if let Some(next_chunk) = chunks.get_mut(target_idx + 1) {
                        next_chunk.oob_byte.get_or_insert(oob_byte);
                    } else if let Some(chunk) = chunks.get_mut(target_idx) {
                        if chunk.data.len() > 1 {
                            let tail = chunk.data.split_off(1);
                            chunks.insert(
                                target_idx + 1,
                                IrWireChunk {
                                    data: tail,
                                    oob_byte: Some(oob_byte),
                                    ttl: None,
                                    use_fake_sendfile: None,
                                    pause_after: Duration::ZERO,
                                },
                            );
                        } else {
                            chunk.oob_byte.get_or_insert(oob_byte);
                        }
                    }
                } else if let Some(chunk) = chunks.get_mut(target_idx) {
                    if local_cut > 0 && local_cut < chunk.data.len() && chunk.oob_byte.is_none() {
                        let tail = chunk.data.split_off(local_cut);
                        chunk.oob_byte = Some(oob_byte);
                        chunks.insert(
                            target_idx + 1,
                            IrWireChunk {
                                data: tail,
                                oob_byte: None,
                                ttl: None,
                                use_fake_sendfile: None,
                                pause_after: Duration::ZERO,
                            },
                        );
                    } else if chunk.oob_byte.is_none() {
                        chunk.oob_byte = Some(oob_byte);
                    }
                }
            }
            IrOpcode::Disorder => {
                let mode = op.arg0 & 0x03;
                let ttl = u32::from(op.arg1.clamp(1, 4));
                if let Some(first) = chunks.first_mut() {
                    match mode {
                        1 => {
                            first.oob_byte.get_or_insert(0x00);
                        }
                        2 => {
                            first.use_fake_sendfile = Some((ttl as u8, 0));
                        }
                        _ => {
                            first.ttl = Some(ttl);
                        }
                    }
                }
            }
            IrOpcode::FakeDecoy => {
                let (template, ttl_mode, ttl_param, repeats) = decode_fake_decoy_params(op);
                let resolved_ttl = match ttl_mode {
                    0 => resolve_decoy_ttl(None, ctx.estimated_hops, Some(ttl_param.max(1))),
                    1 => resolve_decoy_ttl(Some(ttl_param.clamp(1, 8)), ctx.estimated_hops, None),
                    _ => resolve_decoy_ttl(None, ctx.estimated_hops, Some(SAFE_FALLBACK_DECOY_TTL)),
                };
                for _ in 0..repeats {
                    if fake_decoys.len() < usize::from(MAX_TOTAL_FAKE_DECOY_REPEATS) {
                        fake_decoys.push((template, resolved_ttl));
                    }
                }
                let (saved_oob, saved_ttl) = if let Some(first) = chunks.first_mut() {
                    first.use_fake_sendfile = Some((resolved_ttl, template));
                    (first.oob_byte.take(), first.ttl.take())
                } else {
                    (None, None)
                };
                if saved_oob.is_some() || saved_ttl.is_some() {
                    if let Some(next_chunk) =
                        chunks.get_mut(1).filter(|c| c.use_fake_sendfile.is_none())
                    {
                        if let Some(oob) = saved_oob {
                            next_chunk.oob_byte.get_or_insert(oob);
                        }
                        if let Some(ttl) = saved_ttl {
                            next_chunk.ttl.get_or_insert(ttl);
                        }
                    } else if chunks.first().is_some_and(|c| c.data.len() > 1) {
                        let tail = chunks[0].data.split_off(1);
                        chunks.insert(
                            1,
                            IrWireChunk {
                                data: tail,
                                oob_byte: saved_oob,
                                ttl: saved_ttl,
                                use_fake_sendfile: None,
                                pause_after: Duration::ZERO,
                            },
                        );
                    } else if let Some(first) = chunks.first_mut() {
                        // Single-byte chunk: keep fake-TTL decoy and restore oob_byte/ttl so both execute if fallback occurs.
                        first.oob_byte = saved_oob;
                        first.ttl = saved_ttl;
                    }
                }
            }
            IrOpcode::DelayMs => {
                let req_ms = decode_delay_ms(op);
                let avail = MAX_TOTAL_DELAY_MS.saturating_sub(total_delay_used_ms);
                let applied = req_ms.min(avail);
                match op.arg1 & 0x03 {
                    1 => {
                        let count = chunks.len().max(1) as u16;
                        let per_chunk = applied / count;
                        total_delay_used_ms =
                            total_delay_used_ms.saturating_add(per_chunk.saturating_mul(count));
                        let d = Duration::from_millis(u64::from(per_chunk));
                        for c in &mut chunks {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                    2 => {
                        total_delay_used_ms = total_delay_used_ms.saturating_add(applied);
                        let d = Duration::from_millis(u64::from(applied));
                        if let Some(c) = chunks.get_mut(1) {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                    _ => {
                        total_delay_used_ms = total_delay_used_ms.saturating_add(applied);
                        let d = Duration::from_millis(u64::from(applied));
                        if let Some(c) = chunks.first_mut() {
                            c.pause_after = c.pause_after.saturating_add(d);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(IrExecutionPlan {
        canonical_ir,
        preconnect,
        chunks,
        fake_decoys,
        quic_block_fallback,
        quic_fake_init,
        quic_crypto_frag,
        quic_pad_target,
    })
}

fn split_uniform(data: &[u8], max_chunks: usize) -> Vec<Vec<u8>> {
    let n = max_chunks.max(2);
    let step = (data.len() / n).max(1);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() && out.len() + 1 < n {
        let end = (off + step).min(data.len());
        out.push(data[off..end].to_vec());
        off = end;
    }
    if off < data.len() {
        out.push(data[off..].to_vec());
    }
    out
}

struct TcpTtlRestoreGuard<'a> {
    stream: &'a mut TcpStream,
    orig_ttl: Option<u32>,
}

impl Drop for TcpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        restore_tcp_ttl(self.stream, self.orig_ttl.take());
    }
}

struct UdpTtlRestoreGuard<'a> {
    sock: &'a UdpSocket,
    target: SocketAddr,
    orig_ttl: Option<u32>,
}

impl Drop for UdpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        restore_udp_ttl(self.sock, self.target, self.orig_ttl.take());
    }
}

/// Executes a validated `StrategyIr` over an already-connected non-root `TcpStream`.
pub async fn execute_strategy_ir_tcp(
    stream: &mut TcpStream,
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> io::Result<IrExecutionMetrics> {
    let mut effective_ctx = ctx.clone();
    if effective_ctx.dst_port.is_none() {
        effective_ctx.dst_port = stream.peer_addr().ok().map(|sa| sa.port());
    }
    let plan = compile_strategy_ir(ir, payload, &effective_ctx).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid strategy_ir: {e}"),
        )
    })?;
    let _ = stream.set_nodelay(true);
    let mut kept_memfds: Vec<FakeMemfdState> = Vec::new();
    let mut wire_bytes_written = 0usize;
    let is_loopback = stream.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));

    for chunk in &plan.chunks {
        if let Some((fake_ttl, template)) = chunk.use_fake_sendfile {
            if !is_loopback {
                let kind = if template == 0 {
                    FakePayloadKind::FullTlsHello
                } else {
                    FakePayloadKind::MidSniDecoy
                };
                send_fake_chunk_async(
                    stream,
                    &chunk.data,
                    u32::from(fake_ttl),
                    kind,
                    chunk.pause_after,
                    &mut kept_memfds,
                )
                .await?;
                wire_bytes_written = wire_bytes_written.saturating_add(chunk.data.len());
                continue;
            }
        }

        let orig_ttl = if is_loopback {
            None
        } else {
            chunk.ttl.and_then(|t| set_tcp_ttl(stream, t))
        };

        let send_res = {
            let ttl_guard = TcpTtlRestoreGuard { stream, orig_ttl };
            let res = if let Some(oob_byte) = chunk.oob_byte {
                let mut oob_buf = Vec::with_capacity(chunk.data.len() + 1);
                oob_buf.extend_from_slice(&chunk.data);
                oob_buf.push(oob_byte);
                send_tcp_oob(ttl_guard.stream, &oob_buf).await
            } else {
                async {
                    ttl_guard.stream.write_all(&chunk.data).await?;
                    ttl_guard.stream.flush().await
                }
                .await
            };
            if orig_ttl.is_some() && !chunk.pause_after.is_zero() {
                tokio::time::sleep(chunk.pause_after).await;
            }
            res
        };
        send_res?;
        wire_bytes_written = wire_bytes_written.saturating_add(chunk.data.len());

        if orig_ttl.is_none() && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
    }

    let tcp_info = read_tcp_info(stream);
    Ok(IrExecutionMetrics {
        canonical_ir: plan.canonical_ir,
        wire_bytes_written,
        chunk_count: plan.chunks.len(),
        tcp_info,
    })
}

/// Executes a validated UDP / QUIC `StrategyIr` over a protected `UdpSocket`.
pub async fn execute_strategy_ir_udp(
    sock: &UdpSocket,
    target: SocketAddr,
    ir: &StrategyIr,
    payload: &[u8],
    ctx: &IrExecutionContext,
) -> io::Result<IrExecutionMetrics> {
    let plan = compile_strategy_ir(ir, payload, ctx).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid strategy_ir: {e}"),
        )
    })?;

    if plan.quic_block_fallback {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "quic_block_fallback_ir",
        ));
    }

    let mut wire_bytes_written = 0usize;
    let mut chunk_count = 0usize;
    let is_loopback = is_loopback_ip(target.ip());

    if let Some((repeats, decoy_ttl, pad_bytes)) = plan.quic_fake_init {
        if !is_loopback {
            let mut decoy =
                build_quic_v2_upgrade_decoy(payload).unwrap_or_else(|| payload.to_vec());
            if usize::from(pad_bytes) > decoy.len() {
                decoy.resize(usize::from(pad_bytes).min(1450), 0x00);
            }
            if let Some(orig_ttl) = set_udp_ttl(sock, target, u32::from(decoy_ttl)) {
                let _ttl_guard = UdpTtlRestoreGuard {
                    sock,
                    target,
                    orig_ttl: Some(orig_ttl),
                };
                for _ in 0..repeats {
                    if let Ok(n) = sock.send_to(&decoy, target).await {
                        wire_bytes_written = wire_bytes_written.saturating_add(n);
                        chunk_count += 1;
                    }
                }
            }
        }
    }

    let mut out_payload = payload.to_vec();
    let is_quic_v1_initial = out_payload.len() >= 5
        && (out_payload[0] & 0xf0) == 0xc0
        && out_payload[1..5] == [0x00, 0x00, 0x00, 0x01];
    if is_quic_v1_initial {
        if let Some((target_len, _v2_hint)) = plan.quic_pad_target {
            let tgt = usize::from(target_len).clamp(1200, 1472);
            if out_payload.len() < tgt {
                out_payload.resize(tgt, 0x00);
            }
        }
    }

    // Never slice an already-AEAD-encrypted QUIC Initial datagram into raw UDP fragments;
    // genuine QUIC CRYPTO fragmentation must seal independent >=1200B packets at the QUIC framing layer.
    let n = sock.send_to(&out_payload, target).await?;
    wire_bytes_written = wire_bytes_written.saturating_add(n);
    chunk_count += 1;

    Ok(IrExecutionMetrics {
        canonical_ir: plan.canonical_ir,
        wire_bytes_written,
        chunk_count,
        tcp_info: None,
    })
}

/// Deterministic 5–10% exploration trigger gate for Offline RL telemetry collection.
pub const fn should_trigger_exploration(episode_seed: u64, rate_pct: u8) -> bool {
    let bounded = if rate_pct > 20 { 20 } else { rate_pct };
    if bounded == 0 {
        return false;
    }
    (episode_seed % 100) < (bounded as u64)
}

/// Generates a validated, safe exploration mutation from a base `StrategyIr` within `caps` and `protocol`.
pub fn mutate_strategy_ir_for_exploration(
    base: &StrategyIr,
    caps: RuntimeCaps,
    protocol: IrProtocolContext,
    seed: u64,
) -> Option<StrategyIr> {
    let mut candidates: Vec<StrategyIr> = Vec::new();

    match protocol {
        IrProtocolContext::Tls => {
            let mut m0 = base.clone();
            if !m0.ops.iter().any(|o| o.opcode == IrOpcode::TlsRecSplit)
                && m0.ops.len() < MAX_IR_OPS
            {
                m0.trigger = IrTrigger::TlsClientHello;
                m0.ops.insert(
                    0,
                    IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
                );
                candidates.push(m0);
            }
            let mut m1 = base.clone();
            if m1.ops.len() < MAX_IR_OPS {
                m1.ops.push(IrOp::new(IrOpcode::DelayMs, 5, 0));
                candidates.push(m1);
            }
            let mut m2 = base.clone();
            if !m2.ops.iter().any(|o| o.opcode == IrOpcode::WindowClamp)
                && m2.ops.len() < MAX_IR_OPS
            {
                m2.ops.insert(0, IrOp::new(IrOpcode::WindowClamp, 22, 6));
                candidates.push(m2);
            }
        }
        IrProtocolContext::Any => {
            let mut m1 = base.clone();
            if m1.ops.len() < MAX_IR_OPS {
                m1.ops.push(IrOp::new(IrOpcode::DelayMs, 5, 0));
                candidates.push(m1);
            }
            let mut m2 = base.clone();
            if !m2.ops.iter().any(|o| o.opcode == IrOpcode::WindowClamp)
                && m2.ops.len() < MAX_IR_OPS
            {
                m2.ops.insert(0, IrOp::new(IrOpcode::WindowClamp, 22, 6));
                candidates.push(m2);
            }
        }
        IrProtocolContext::Http => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1202220f02100400") {
                candidates.push(m);
            }
        }
        IrProtocolContext::Quic => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1502412320421001") {
                candidates.push(m);
            }
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1501400000") {
                candidates.push(m);
            }
        }
        IrProtocolContext::BinaryNoise => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1412000833080a301600") {
                candidates.push(m);
            }
        }
        IrProtocolContext::Dns => {
            if let Ok(m) = StrategyIr::from_canonical_str("v1:1701440301") {
                candidates.push(m);
            }
        }
    }

    let valid: Vec<StrategyIr> = candidates
        .into_iter()
        .filter(|c| validate_strategy_ir(c, caps, protocol).is_ok() && c != base)
        .collect();
    if valid.is_empty() {
        return None;
    }
    let idx = (seed as usize) % valid.len();
    valid.into_iter().nth(idx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use bootfi_model::{strategy_ir_for_legacy_name, IrFlags, SAFE_FALLBACK_DECOY_TTL};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn sample_tls_client_hello(host: &str) -> Vec<u8> {
        let h = host.as_bytes();
        let sni_list_len = 3 + h.len();
        let sni_ext_len = 2 + sni_list_len;
        let mut body = Vec::with_capacity(96 + h.len());
        body.push(0x01);
        let len_pos = body.len();
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        let exts_len = 4 + sni_ext_len + 4 + 5;
        body.extend_from_slice(&(exts_len as u16).to_be_bytes());
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(h.len() as u16).to_be_bytes());
        body.extend_from_slice(h);
        body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        let hs_len = body.len() - 4;
        body[len_pos] = ((hs_len >> 16) & 0xff) as u8;
        body[len_pos + 1] = ((hs_len >> 8) & 0xff) as u8;
        body[len_pos + 2] = (hs_len & 0xff) as u8;
        let mut rec = Vec::with_capacity(5 + body.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    #[test]
    fn legacy_mappings_compile_and_decoy_ttl_falls_back_safely() {
        let ch = sample_tls_client_hello("video-edge-01.example");
        let ctx = IrExecutionContext::default();
        for name in [
            "plain",
            "raw_split_sni",
            "split1_oob_sni",
            "disorder1_tlsrec_sni",
            "fake_ttl_oob",
            "geneva_composite",
            "winclamp_mss_disorder",
            "sni_padding_split",
        ] {
            let canon = strategy_ir_for_legacy_name(name).unwrap();
            let ir = StrategyIr::from_canonical_str(canon).unwrap();
            let plan = compile_strategy_ir(&ir, &ch, &ctx).unwrap();
            assert_eq!(plan.canonical_ir, canon);
            assert!(!plan.chunks.is_empty());
            for &(_tpl, ttl) in &plan.fake_decoys {
                assert_eq!(ttl, SAFE_FALLBACK_DECOY_TTL);
            }
        }
    }

    #[test]
    fn binary_noise_whatsapp_rejects_oob_even_when_context_is_any() {
        let wa_noise = b"WA\x06\x03\x00\x00\x12noise_handshake_payload";
        let oob_ir = StrategyIr::from_canonical_str("v1:1301140100").unwrap();
        let ctx = IrExecutionContext {
            protocol: IrProtocolContext::Any,
            ..IrExecutionContext::default()
        };
        assert!(compile_strategy_ir(&oob_ir, wa_noise, &ctx).is_err());

        let safe_ir = StrategyIr::from_canonical_str("v1:1412000833080a301600").unwrap();
        assert!(compile_strategy_ir(&safe_ir, wa_noise, &ctx).is_ok());
    }

    #[test]
    fn tier_b_rejected_on_android_non_root() {
        let ch = sample_tls_client_hello("media-node.example");
        let raw_ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: vec![IrOp::new(IrOpcode::RawBadSum, 1, 0)],
        };
        assert_eq!(
            compile_strategy_ir(&raw_ir, &ch, &IrExecutionContext::default()),
            Err(IrValidationError::TierBNotAllowed(IrOpcode::RawBadSum))
        );
    }

    #[tokio::test]
    async fn tcp_executor_splits_client_hello_and_captures_tcp_info() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 4096];
            let n1 = s.read(&mut first).await.unwrap();
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
            (first[..n1].to_vec(), rest)
        });

        let ch = sample_tls_client_hello("blocked-video.example");
        let ir = StrategyIr::from_canonical_str("v1:1123110200100100130001").unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let metrics =
            execute_strategy_ir_tcp(&mut client, &ir, &ch, &IrExecutionContext::default())
                .await
                .unwrap();
        let _ = client.shutdown().await;
        let (first, rest) = srv.await.unwrap();

        assert!(metrics.chunk_count >= 2);
        assert!(metrics.wire_bytes_written >= ch.len());
        assert!(!first
            .windows(b"blocked-video.example".len())
            .any(|w| w == b"blocked-video.example"));
        assert!(first.len() + rest.len() >= ch.len());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(metrics.tcp_info.is_some());
    }

    #[test]
    fn exploration_mutator_always_produces_valid_ir_and_respects_rate() {
        let base = StrategyIr::from_canonical_str("v1:1121100200").unwrap();
        for seed in 0..32u64 {
            let mutated = mutate_strategy_ir_for_exploration(
                &base,
                RuntimeCaps::ANDROID_NON_ROOT,
                IrProtocolContext::Tls,
                seed,
            )
            .expect("must produce valid TLS exploration mutation");
            assert!(validate_strategy_ir(
                &mutated,
                RuntimeCaps::ANDROID_NON_ROOT,
                IrProtocolContext::Tls
            )
            .is_ok());
            assert_ne!(mutated, base);
        }
        let triggers = (0..100u64)
            .filter(|&s| should_trigger_exploration(s, 8))
            .count();
        assert_eq!(triggers, 8);
    }

    #[test]
    fn ir_chunks_preserve_exact_client_hello_bytes_and_delay_budget() {
        let ch = sample_tls_client_hello("exact-transcript.example");
        let ctx = IrExecutionContext::default();
        for name in [
            "plain",
            "raw_split_sni",
            "split1_oob_sni",
            "raw_oob",
            "raw_disorder",
            "fake_ttl_oob",
            "sni_padding_split",
        ] {
            let ir =
                StrategyIr::from_canonical_str(strategy_ir_for_legacy_name(name).unwrap()).unwrap();
            let plan = compile_strategy_ir(&ir, &ch, &ctx).unwrap();
            let reassembled: Vec<u8> = plan
                .chunks
                .iter()
                .flat_map(|c| c.data.iter().copied())
                .collect();
            assert_eq!(
                reassembled, ch,
                "strategy {name} corrupted ClientHello bytes"
            );
        }

        let oob_ir = StrategyIr::from_canonical_str("v1:1301140100").unwrap();
        let port_5222_ctx = IrExecutionContext {
            protocol: IrProtocolContext::Any,
            dst_port: Some(5222),
            ..IrExecutionContext::default()
        };
        assert!(compile_strategy_ir(&oob_ir, b"continuation", &port_5222_ctx).is_err());

        let delay_ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: vec![
                IrOp::new(IrOpcode::MultiSplit, 0, 8),
                IrOp::new(IrOpcode::DelayMs, 125, 1),
            ],
        };
        let delay_plan = compile_strategy_ir(&delay_ir, &ch, &ctx).unwrap();
        let total_pause_ms: u128 = delay_plan
            .chunks
            .iter()
            .map(|c| c.pause_after.as_millis())
            .sum();
        assert!(total_pause_ms <= u128::from(MAX_TOTAL_DELAY_MS));
    }

    #[test]
    fn iter2_fake_decoy_on_oob_preserves_oob_byte_and_boundary_split() {
        let ch = sample_tls_client_hello("oob-decoy.example");
        let ctx = IrExecutionContext::default();
        let ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: vec![
                IrOp::new(IrOpcode::Oob, 1, 0x42),
                IrOp::new(IrOpcode::FakeDecoy, 0, 2),
            ],
        };
        let Ok(plan) = compile_strategy_ir(&ir, &ch, &ctx) else {
            panic!("compile_strategy_ir failed");
        };
        assert!(
            plan.chunks.iter().any(|c| c.oob_byte == Some(0x42)),
            "FakeDecoy colliding with Oob must preserve oob_byte"
        );
        let reassembled: Vec<u8> = plan
            .chunks
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        assert_eq!(reassembled, ch);

        // Oob cut at exact boundary of prior Split chunk (pos=5) must keep bytes intact.
        let boundary_ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: IrFlags::default(),
            trigger_arg: None,
            ops: vec![
                IrOp::new(IrOpcode::Split, 5, 0),
                IrOp::new(IrOpcode::Oob, 5, 0x55),
            ],
        };
        let Ok(b_plan) = compile_strategy_ir(&boundary_ir, &ch, &ctx) else {
            panic!("boundary compile_strategy_ir failed");
        };
        assert!(b_plan.chunks.iter().any(|c| c.oob_byte == Some(0x55)));
        let b_reassembled: Vec<u8> = b_plan
            .chunks
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        assert_eq!(b_reassembled, ch);
    }

    #[test]
    fn conditional_trigger_gates_desync_execution() {
        let ir = StrategyIr {
            version: bootfi_model::STRATEGY_IR_VERSION,
            trigger: IrTrigger::OnRetransmit,
            flags: bootfi_model::IrFlags {
                has_trigger_arg: true,
                preserve_tls_transcript: true,
                ipv4_and_ipv6_safe: true,
            },
            trigger_arg: Some(2),
            ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4)],
        };
        let payload = b"0123456789abcdef";

        // Below threshold -> clean passthrough (1 unsplit chunk).
        let ctx_clean = IrExecutionContext {
            retrans_count: 0,
            ..IrExecutionContext::default()
        };
        let plan_clean = compile_strategy_ir(&ir, payload, &ctx_clean).expect("compile clean");
        assert_eq!(plan_clean.chunks.len(), 1);
        assert_eq!(plan_clean.chunks[0].data, payload);

        // At threshold -> split activates (2 chunks).
        let ctx_retrans = IrExecutionContext {
            retrans_count: 2,
            ..IrExecutionContext::default()
        };
        let plan_retrans =
            compile_strategy_ir(&ir, payload, &ctx_retrans).expect("compile retrans");
        assert_eq!(plan_retrans.chunks.len(), 2);

        // OutPacketRange [2, 3]
        let ir_range = StrategyIr {
            version: bootfi_model::STRATEGY_IR_VERSION,
            trigger: IrTrigger::OutPacketRange,
            flags: bootfi_model::IrFlags {
                has_trigger_arg: true,
                preserve_tls_transcript: true,
                ipv4_and_ipv6_safe: true,
            },
            trigger_arg: Some(bootfi_model::encode_out_packet_range(2, 3)),
            ops: vec![IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4)],
        };
        assert!(!should_trigger_ir(
            &ir_range,
            &IrExecutionContext {
                out_packet_index: 1,
                ..IrExecutionContext::default()
            }
        ));
        assert!(should_trigger_ir(
            &ir_range,
            &IrExecutionContext {
                out_packet_index: 2,
                ..IrExecutionContext::default()
            }
        ));
        assert!(should_trigger_ir(
            &ir_range,
            &IrExecutionContext {
                out_packet_index: 3,
                ..IrExecutionContext::default()
            }
        ));
        assert!(!should_trigger_ir(
            &ir_range,
            &IrExecutionContext {
                out_packet_index: 4,
                ..IrExecutionContext::default()
            }
        ));
    }

    #[test]
    fn iter1_untriggered_ir_does_not_leak_preconnect_or_quic_mutations() {
        let ch = sample_tls_client_hello("cond.example");
        let tcp_ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::OnRetransmit,
            flags: bootfi_model::IrFlags {
                has_trigger_arg: true,
                preserve_tls_transcript: true,
                ipv4_and_ipv6_safe: true,
            },
            trigger_arg: Some(3),
            ops: vec![
                IrOp::new(IrOpcode::WindowClamp, 22, 6),
                IrOp::new(IrOpcode::MssClamp, 22, 0),
                IrOp::new(IrOpcode::Split, IrAnchor::SniMid as u8, 0),
            ],
        };
        let plan = compile_strategy_ir(
            &tcp_ir,
            &ch,
            &IrExecutionContext {
                retrans_count: 0,
                ..IrExecutionContext::default()
            },
        )
        .expect("compile");
        assert_eq!(plan.preconnect, IrPreconnectPlan::default());
        assert_eq!(plan.chunks.len(), 1);
        assert_eq!(plan.chunks[0].data, ch);

        let quic_ir = StrategyIr {
            version: 1,
            trigger: IrTrigger::OnRetryAttempt,
            flags: bootfi_model::IrFlags {
                has_trigger_arg: true,
                preserve_tls_transcript: true,
                ipv4_and_ipv6_safe: true,
            },
            trigger_arg: Some(2),
            ops: vec![
                IrOp::new(IrOpcode::QuicBlockFallback, 0, 0),
                IrOp::new(IrOpcode::QuicFakeInit, 0x23, 0x20),
            ],
        };
        let q_plan = compile_strategy_ir(
            &quic_ir,
            b"quic-init",
            &IrExecutionContext {
                protocol: IrProtocolContext::Quic,
                attempt_index: 0,
                ..IrExecutionContext::default()
            },
        )
        .expect("quic compile");
        assert!(!q_plan.quic_block_fallback);
        assert!(q_plan.quic_fake_init.is_none());
    }

    #[test]
    fn iter1_canonical_fake_ttl_oob_geneva_and_multisplit_precedence() {
        let ch = sample_tls_client_hello("video-edge.example.com");
        let ctx = IrExecutionContext::default();

        // fake_ttl_oob: [FakeDecoy, Oob] must place oob_byte on a separate chunk from fake sendfile.
        let fake_oob = StrategyIr::from_canonical_str("v1:1122200112140100").expect("decode");
        let fo_plan = compile_strategy_ir(&fake_oob, &ch, &ctx).expect("compile");
        assert!(fo_plan.chunks[0].use_fake_sendfile.is_some());
        assert!(fo_plan.chunks[0].oob_byte.is_none());
        assert!(fo_plan
            .chunks
            .iter()
            .skip(1)
            .any(|c| c.oob_byte.is_some() && c.use_fake_sendfile.is_none()));

        // geneva_composite: Disorder TTL must survive onto chunks[1] instead of being shadowed by chunks[0].use_fake_sendfile.
        let geneva = StrategyIr::from_canonical_str("v1:1125301606200112110200100100130001")
            .expect("decode");
        let g_plan = compile_strategy_ir(&geneva, &ch, &ctx).expect("compile");
        assert!(g_plan.chunks[0].use_fake_sendfile.is_some());
        assert_eq!(g_plan.chunks[0].ttl, None);
        assert!(g_plan.chunks.len() >= 3);
        assert_eq!(g_plan.chunks[1].ttl, Some(1));

        // Split + MultiSplit: MultiSplit runs first so Split is not wiped out.
        let combo = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: bootfi_model::IrFlags::default(),
            trigger_arg: None,
            ops: vec![
                IrOp::new(IrOpcode::Split, IrAnchor::Abs as u8, 4),
                IrOp::new(IrOpcode::MultiSplit, 0, 3),
            ],
        };
        let c_plan = compile_strategy_ir(&combo, &ch, &ctx).expect("compile");
        assert!(c_plan.chunks.len() >= 4);
        let reassembled: Vec<u8> = c_plan
            .chunks
            .iter()
            .flat_map(|c| c.data.iter().copied())
            .collect();
        assert_eq!(reassembled, ch);

        // TlsRecSplit + Split(SniStart) cuts at the real SNI start inside multi-record wire data.
        let tlsrec_split = StrategyIr {
            version: 1,
            trigger: IrTrigger::TlsClientHello,
            flags: bootfi_model::IrFlags::default(),
            trigger_arg: None,
            ops: vec![
                IrOp::new(IrOpcode::TlsRecSplit, IrAnchor::SniMid as u8, 0),
                IrOp::new(IrOpcode::Split, IrAnchor::SniStart as u8, 0),
            ],
        };
        let ts_plan = compile_strategy_ir(&tlsrec_split, &ch, &ctx).expect("compile");
        assert_eq!(ts_plan.chunks.len(), 3);
        assert!(ts_plan.chunks[1].data.starts_with(b"video-edge"));
    }
}
